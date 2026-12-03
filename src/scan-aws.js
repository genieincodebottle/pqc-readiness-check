// AWS scanner. READ-ONLY: it only runs list-*, get-* and describe-* through your AWS CLI.
// Covers CloudFront (viewer TLS, origins, signing keys), ACM, KMS, RDS and ELBv2.
// Each section fails soft: a missing permission skips that section with a note.
import { execFile } from 'node:child_process';
import { createPublicKey } from 'node:crypto';

const READ_ONLY = /^(list-|get-|describe-)/;

export function makeAws({ profile, region } = {}) {
    return function aws(service, op, args = [], { reg } = {}) {
        if (!READ_ONLY.test(op)) return Promise.reject(new Error(`refusing non-read-only call ${service} ${op}`));
        const full = [service, op, ...args, '--output', 'json'];
        if (profile) full.push('--profile', profile);
        if (reg || region) full.push('--region', reg || region);
        return new Promise((resolve, reject) => {
            execFile('aws', full, { maxBuffer: 64 * 1024 * 1024, windowsHide: true }, (err, stdout, stderr) => {
                if (err) {
                    const msg = (stderr || err.message || '').trim().split('\n').pop();
                    return reject(new Error(err.code === 'ENOENT' ? 'AWS CLI not found on PATH' : msg));
                }
                try { resolve(stdout.trim() ? JSON.parse(stdout) : {}); } catch (e) { reject(e); }
            });
        });
    };
}

async function mapLimit(items, limit, fn) {
    const out = new Array(items.length);
    let i = 0;
    await Promise.all(Array.from({ length: Math.min(limit, items.length) }, async () => {
        while (i < items.length) { const k = i++; out[k] = await fn(items[k]); }
    }));
    return out;
}

const OLD_CF_POLICY = /^(SSLv3|TLSv1$|TLSv1_2016|TLSv1\.1_2016)/;

export async function scanAws({ profile, region = 'us-east-1', aws = makeAws({ profile, region }) } = {}) {
    const out = { findings: [], inventory: [], notes: [] };
    const add = (rule, target, evidence) => out.findings.push({ rule, target, source: 'aws', evidence });
    const section = async (name, fn) => {
        try { await fn(); } catch (e) { out.notes.push(`AWS ${name}: skipped (${e.message})`); }
    };

    await section('CloudFront distributions', async () => {
        const res = await aws('cloudfront', 'list-distributions', [], { reg: 'us-east-1' });
        for (const d of res.DistributionList?.Items || []) {
            const target = `cloudfront ${d.Id} (${(d.Aliases?.Items || []).slice(0, 2).join(', ') || d.DomainName})`;
            const vc = d.ViewerCertificate || {};
            const minTls = vc.CloudFrontDefaultCertificate ? 'TLSv1 (default *.cloudfront.net certificate)' : vc.MinimumProtocolVersion;
            if (vc.CloudFrontDefaultCertificate || OLD_CF_POLICY.test(vc.MinimumProtocolVersion || '')) add('AWS_CF_OLD_TLS_POLICY', target, `Viewer minimum protocol ${minTls}.`);
            const custom = (d.Origins?.Items || []).filter((o) => o.CustomOriginConfig);
            for (const o of custom) {
                const legacy = (o.CustomOriginConfig.OriginSslProtocols?.Items || []).filter((p) => /SSLv3|TLSv1$|TLSv1\.1/.test(p));
                if (legacy.length) out.notes.push(`${target}: origin ${o.DomainName} allows ${legacy.join(', ')} to the origin.`);
            }
            if (custom.length) add('AWS_CF_ORIGIN_CLASSICAL', target, `Custom origin(s): ${custom.map((o) => `${o.DomainName} (${o.CustomOriginConfig.OriginProtocolPolicy})`).join(', ')}.`);
            out.inventory.push({ asset: target, kind: 'cloudfront', viewerMinTls: minTls, certificate: vc.ACMCertificateArn || (vc.CloudFrontDefaultCertificate ? 'default' : vc.IAMCertificateId), customOrigins: custom.map((o) => o.DomainName) });
        }
    });

    await section('ACM certificates', async () => {
        const regions = [...new Set(['us-east-1', region])];
        for (const reg of regions) {
            const res = await aws('acm', 'list-certificates', ['--certificate-statuses', 'ISSUED'], { reg });
            for (const c of res.CertificateSummaryList || []) {
                const target = `acm ${reg} ${c.DomainName}`;
                out.inventory.push({ asset: target, kind: 'acm-certificate', keyAlgorithm: c.KeyAlgorithm || 'unknown', inUse: c.InUse ?? null });
                if (/^RSA/i.test(c.KeyAlgorithm || '') && c.InUse !== false) add('AWS_ACM_RSA', target, `Key algorithm ${c.KeyAlgorithm}${c.InUse ? ', in use' : ''}.`);
            }
        }
    });

    await section('CloudFront signing keys', async () => {
        const keys = (await aws('cloudfront', 'list-public-keys', [], { reg: 'us-east-1' })).PublicKeyList?.Items || [];
        const groups = (await aws('cloudfront', 'list-key-groups', [], { reg: 'us-east-1' })).KeyGroupList?.Items || [];
        const inGroup = new Map();
        for (const g of groups) for (const id of g.KeyGroup?.KeyGroupConfig?.Items || []) inGroup.set(id, g.KeyGroup.KeyGroupConfig.Name);
        for (const k of keys) {
            const pk = await aws('cloudfront', 'get-public-key', ['--id', k.Id], { reg: 'us-east-1' });
            let type = 'unknown', bits = '';
            try {
                const key = createPublicKey(pk.PublicKey.PublicKeyConfig.EncodedKey);
                type = key.asymmetricKeyType;
                bits = key.asymmetricKeyDetails?.modulusLength || key.asymmetricKeyDetails?.namedCurve || '';
            } catch { /* leave unknown */ }
            const target = `cloudfront public key ${k.Id} (${k.Name})`;
            out.inventory.push({ asset: target, kind: 'cloudfront-signing-key', key: `${type} ${bits}`.trim(), keyGroup: inGroup.get(k.Id) || null });
            if (type === 'rsa') add('AWS_CF_SIGNING_KEY_RSA', target, `RSA ${bits}${inGroup.get(k.Id) ? `, trusted via key group ${inGroup.get(k.Id)}` : ', not in a key group'}.`);
        }
    });

    await section('KMS keys', async () => {
        const keys = (await aws('kms', 'list-keys', ['--max-items', '200'])).Keys || [];
        const metas = await mapLimit(keys, 5, (k) => aws('kms', 'describe-key', ['--key-id', k.KeyId]).then((r) => r.KeyMetadata).catch(() => null));
        let customerSymmetric = 0;
        for (const m of metas.filter(Boolean)) {
            if (m.KeyManager !== 'CUSTOMER' || m.KeyState !== 'Enabled') continue;
            const spec = m.KeySpec || m.CustomerMasterKeySpec || '';
            const target = `kms ${m.KeyId} (${spec}, ${m.KeyUsage})`;
            if (spec === 'SYMMETRIC_DEFAULT') { customerSymmetric += 1; continue; }
            out.inventory.push({ asset: target, kind: 'kms-key', keySpec: spec, usage: m.KeyUsage });
            if (/^RSA/.test(spec) && m.KeyUsage === 'ENCRYPT_DECRYPT') add('AWS_KMS_RSA_ENCRYPT', target, `KeySpec ${spec} used for ENCRYPT_DECRYPT.`);
            else if (/^(RSA|ECC)/.test(spec) && m.KeyUsage === 'SIGN_VERIFY') add('AWS_KMS_CLASSICAL_SIGN', target, `KeySpec ${spec} used for SIGN_VERIFY.`);
        }
        out.notes.push(`KMS: ${customerSymmetric} enabled customer-managed symmetric key(s) (AES-256, no action needed); AWS-managed keys are symmetric too.`);
    });

    await section('RDS', async () => {
        const dbs = (await aws('rds', 'describe-db-instances')).DBInstances || [];
        for (const db of dbs) {
            const target = `rds ${db.DBInstanceIdentifier} (${db.Engine} ${db.EngineVersion})`;
            if (!db.StorageEncrypted) add('AWS_RDS_UNENCRYPTED', target, 'StorageEncrypted is false.');
            if (/rsa|rds-ca-2019/i.test(db.CACertificateIdentifier || '')) add('AWS_RDS_RSA_CA', target, `CA ${db.CACertificateIdentifier}.`);
            const pg = db.DBParameterGroups?.[0]?.DBParameterGroupName;
            let tls = 'unknown';
            if (pg && /postgres|mysql|mariadb/.test(db.Engine)) {
                const name = /postgres/.test(db.Engine) ? 'rds.force_ssl' : 'require_secure_transport';
                const params = (await aws('rds', 'describe-db-parameters', ['--db-parameter-group-name', pg, '--query', `Parameters[?ParameterName=='${name}']`])) || [];
                const value = Array.isArray(params) ? params[0]?.ParameterValue : undefined;
                const major = parseInt(String(db.EngineVersion).split('.')[0], 10);
                const forced = value != null ? ['1', 'ON', 'on'].includes(String(value)) : (/postgres/.test(db.Engine) && major >= 15);
                tls = forced ? 'forced' : 'not forced';
                if (!forced) add('AWS_RDS_TLS_NOT_FORCED', target, `${name} = ${value ?? '(engine default)'} in parameter group ${pg}.`);
            }
            out.inventory.push({ asset: target, kind: 'rds', storageEncrypted: db.StorageEncrypted, ca: db.CACertificateIdentifier, tls });
        }
    });

    await section('Load balancers', async () => {
        const lbs = (await aws('elbv2', 'describe-load-balancers')).LoadBalancers || [];
        for (const lb of lbs) {
            const listeners = (await aws('elbv2', 'describe-listeners', ['--load-balancer-arn', lb.LoadBalancerArn])).Listeners || [];
            for (const l of listeners.filter((x) => ['HTTPS', 'TLS'].includes(x.Protocol))) {
                const target = `elb ${lb.LoadBalancerName} :${l.Port}`;
                out.inventory.push({ asset: target, kind: 'load-balancer-listener', sslPolicy: l.SslPolicy });
                if (!/PQ/i.test(l.SslPolicy || '')) add('AWS_ELB_POLICY_NO_PQ', target, `SslPolicy ${l.SslPolicy}.`);
            }
        }
    });

    return out;
}

// AWS scanner. READ-ONLY: it only runs list-*, get-* and describe-* through your AWS CLI.
// Covers CloudFront (viewer TLS, origins, signing keys), ACM, KMS, RDS (instances and Aurora
// clusters) and ELBv2, across one or more regions. Each section fails soft: a missing permission
// skips that section with a note instead of stopping the scan.
import { execFile } from 'node:child_process';
import { createPublicKey } from 'node:crypto';

const READ_ONLY = /^(list-|get-|describe-)/;
// ACM's ListCertificates returns ONLY RSA_2048 certificates unless key types are requested.
const ACM_KEY_TYPES = 'keyTypes=RSA_1024,RSA_2048,RSA_3072,RSA_4096,EC_prime256v1,EC_secp384r1,EC_secp521r1';
const OLD_CF_POLICY = /^(SSLv3|TLSv1$|TLSv1_2016|TLSv1\.1_2016)/;
const KMS_DESCRIBE_CAP = 500;

export function makeAws({ profile } = {}) {
    return function aws(service, op, args = [], { region } = {}) {
        if (!READ_ONLY.test(op)) return Promise.reject(new Error(`refusing non-read-only call ${service} ${op}`));
        const full = [service, op, ...args, '--output', 'json'];
        if (profile) full.push('--profile', profile);
        if (region) full.push('--region', region);
        return new Promise((resolve, reject) => {
            execFile('aws', full, { maxBuffer: 128 * 1024 * 1024, windowsHide: true, timeout: 120000 }, (err, stdout, stderr) => {
                if (err) {
                    const msg = (stderr || err.message || '').trim().split('\n').filter(Boolean).pop() || 'failed';
                    return reject(new Error(err.code === 'ENOENT' ? 'AWS CLI not found on PATH' : msg));
                }
                try { resolve(stdout.trim() ? JSON.parse(stdout) : {}); } catch (e) { reject(new Error(`unreadable AWS CLI output: ${e.message}`)); }
            });
        });
    };
}

async function mapLimit(items, limit, fn) {
    const out = new Array(items.length);
    let i = 0;
    await Promise.all(Array.from({ length: Math.max(1, Math.min(limit, items.length)) }, async () => {
        while (i < items.length) { const k = i++; out[k] = await fn(items[k]); }
    }));
    return out;
}

/**
 * Options: { profile, region = 'us-east-1', regions = [region], aws } where `aws` replaces the
 * CLI runner (for tests or custom credentials). CloudFront and its certificates are global and
 * always read from us-east-1; ACM, KMS, RDS and ELB are read in every region listed.
 */
export async function scanAws({ profile, region = 'us-east-1', regions, aws = makeAws({ profile }) } = {}) {
    const regionList = [...new Set((regions && regions.length ? regions : [region]).map(String))];
    const out = { findings: [], inventory: [], notes: [] };
    const add = (rule, target, evidence) => out.findings.push({ rule, target, source: 'aws', evidence });
    const section = async (name, fn) => {
        try { await fn(); } catch (e) { out.notes.push(`AWS ${name}: skipped (${e.message})`); }
    };

    // Fail early, with one clear message, when there are no usable credentials.
    try {
        const id = await aws('sts', 'get-caller-identity', [], { region: regionList[0] });
        out.notes.push(`AWS account ${id.Account ? String(id.Account).replace(/^(\d{4})\d+(\d{2})$/, '$1******$2') : '?'}, regions: ${regionList.join(', ')}. Read-only calls only.`);
    } catch (e) {
        out.notes.push(`AWS: not scanned (${e.message}). Check your credentials, profile and AWS CLI install.`);
        return out;
    }

    await section('CloudFront distributions', async () => {
        const res = await aws('cloudfront', 'list-distributions', [], { region: 'us-east-1' });
        for (const d of res.DistributionList?.Items || []) {
            const target = `cloudfront ${d.Id} (${(d.Aliases?.Items || []).slice(0, 2).join(', ') || d.DomainName})`;
            const vc = d.ViewerCertificate || {};
            const minTls = vc.CloudFrontDefaultCertificate ? 'TLSv1 (default *.cloudfront.net certificate)' : vc.MinimumProtocolVersion;
            if (vc.CloudFrontDefaultCertificate || OLD_CF_POLICY.test(vc.MinimumProtocolVersion || '')) add('AWS_CF_OLD_TLS_POLICY', target, `Viewer minimum protocol ${minTls}.`);
            if (vc.IAMCertificateId) out.notes.push(`${target}: uses an IAM server certificate (${vc.IAMCertificateId}); its key type is not checked.`);
            const custom = (d.Origins?.Items || []).filter((o) => o.CustomOriginConfig);
            for (const o of custom) {
                const legacy = (o.CustomOriginConfig.OriginSslProtocols?.Items || []).filter((p) => /SSLv3|TLSv1$|TLSv1\.1/.test(p));
                if (legacy.length) out.notes.push(`${target}: origin ${o.DomainName} allows ${legacy.join(', ')} to the origin.`);
                if (o.CustomOriginConfig.OriginProtocolPolicy === 'http-only') out.notes.push(`${target}: origin ${o.DomainName} is reached over plain HTTP.`);
            }
            if (custom.length) add('AWS_CF_ORIGIN_CLASSICAL', target, `Custom origin(s): ${custom.map((o) => `${o.DomainName} (${o.CustomOriginConfig.OriginProtocolPolicy})`).join(', ')}.`);
            out.inventory.push({ asset: target, kind: 'cloudfront', viewerMinTls: minTls, certificate: vc.ACMCertificateArn || (vc.CloudFrontDefaultCertificate ? 'default' : vc.IAMCertificateId || '?'), customOrigins: custom.map((o) => o.DomainName) });
        }
    });

    await section('CloudFront signing keys', async () => {
        const keys = (await aws('cloudfront', 'list-public-keys', [], { region: 'us-east-1' })).PublicKeyList?.Items || [];
        const groups = (await aws('cloudfront', 'list-key-groups', [], { region: 'us-east-1' })).KeyGroupList?.Items || [];
        const inGroup = new Map();
        for (const g of groups) for (const id of g.KeyGroup?.KeyGroupConfig?.Items || []) inGroup.set(id, g.KeyGroup.KeyGroupConfig.Name);
        for (const k of keys) {
            const pk = await aws('cloudfront', 'get-public-key', ['--id', k.Id], { region: 'us-east-1' });
            let type = 'unknown', detail = '';
            try {
                const key = createPublicKey(pk.PublicKey.PublicKeyConfig.EncodedKey);
                type = key.asymmetricKeyType;
                detail = key.asymmetricKeyDetails?.modulusLength || key.asymmetricKeyDetails?.namedCurve || '';
            } catch { /* leave unknown */ }
            const target = `cloudfront public key ${k.Id} (${k.Name})`;
            out.inventory.push({ asset: target, kind: 'cloudfront-signing-key', key: `${type} ${detail}`.trim(), keyGroup: inGroup.get(k.Id) || null });
            if (type === 'rsa') add('AWS_CF_SIGNING_KEY_RSA', target, `RSA ${detail}${inGroup.get(k.Id) ? `, trusted via key group ${inGroup.get(k.Id)}` : ', not in a key group'}.`);
        }
    });

    for (const reg of [...new Set(['us-east-1', ...regionList])]) {
        await section(`ACM certificates (${reg})`, async () => {
            const res = await aws('acm', 'list-certificates', ['--certificate-statuses', 'ISSUED', '--includes', ACM_KEY_TYPES], { region: reg });
            for (const c of res.CertificateSummaryList || []) {
                const target = `acm ${reg} ${c.DomainName}`;
                out.inventory.push({ asset: target, kind: 'acm-certificate', keyAlgorithm: c.KeyAlgorithm || 'unknown', inUse: c.InUse ?? null });
                if (/^RSA/i.test(c.KeyAlgorithm || '') && c.InUse !== false) {
                    add('AWS_ACM_RSA', target, `Key algorithm ${c.KeyAlgorithm}${c.InUse ? ', in use' : ''}.`);
                    // Two certificates for one domain must not share a fingerprint; the ARN survives renewal.
                    if (c.CertificateArn) out.findings[out.findings.length - 1].fpKey = String(c.CertificateArn).split('/').pop();
                }
            }
        });
    }

    for (const reg of regionList) {
        await section(`KMS keys (${reg})`, async () => {
            const all = (await aws('kms', 'list-keys', [], { region: reg })).Keys || [];
            const keys = all.slice(0, KMS_DESCRIBE_CAP);
            if (all.length > KMS_DESCRIBE_CAP) out.notes.push(`KMS ${reg}: ${all.length} keys; only the first ${KMS_DESCRIBE_CAP} were described.`);
            const metas = await mapLimit(keys, 5, (k) => aws('kms', 'describe-key', ['--key-id', k.KeyId], { region: reg }).then((r) => r.KeyMetadata).catch(() => null));
            let symmetric = 0;
            for (const m of metas.filter(Boolean)) {
                if (m.KeyManager !== 'CUSTOMER' || m.KeyState !== 'Enabled') continue;
                const spec = m.KeySpec || m.CustomerMasterKeySpec || '';
                if (spec === 'SYMMETRIC_DEFAULT' || /^HMAC_/.test(spec)) { symmetric += 1; continue; }
                const target = `kms ${reg} ${m.KeyId} (${spec}, ${m.KeyUsage})`;
                out.inventory.push({ asset: target, kind: 'kms-key', keySpec: spec, usage: m.KeyUsage });
                if (/^RSA/.test(spec) && m.KeyUsage === 'ENCRYPT_DECRYPT') add('AWS_KMS_RSA_ENCRYPT', target, `KeySpec ${spec} used for ENCRYPT_DECRYPT.`);
                else if (/^(RSA|ECC)/.test(spec) && m.KeyUsage === 'SIGN_VERIFY') add('AWS_KMS_CLASSICAL_SIGN', target, `KeySpec ${spec} used for SIGN_VERIFY.`);
            }
            out.notes.push(`KMS ${reg}: ${symmetric} enabled customer-managed symmetric or HMAC key(s), no action needed. AWS-managed keys are symmetric too.`);
        });

        await section(`RDS (${reg})`, async () => {
            const dbs = (await aws('rds', 'describe-db-instances', [], { region: reg })).DBInstances || [];
            const clusters = new Map();
            for (const db of dbs) {
                const target = `rds ${reg} ${db.DBInstanceIdentifier} (${db.Engine} ${db.EngineVersion})`;
                if (!db.StorageEncrypted) add('AWS_RDS_UNENCRYPTED', target, 'StorageEncrypted is false.');
                if (/rsa|rds-ca-2019/i.test(db.CACertificateIdentifier || '')) add('AWS_RDS_RSA_CA', target, `CA ${db.CACertificateIdentifier}.`);
                const isPg = /postgres/.test(db.Engine), isMy = /mysql|mariadb/.test(db.Engine);
                const param = isPg ? 'rds.force_ssl' : isMy ? 'require_secure_transport' : null;
                let tls = 'not checked';
                if (param && db.DBClusterIdentifier) {
                    // Aurora: TLS enforcement lives in the cluster parameter group.
                    if (!clusters.has(db.DBClusterIdentifier)) {
                        const c = (await aws('rds', 'describe-db-clusters', ['--db-cluster-identifier', db.DBClusterIdentifier], { region: reg })).DBClusters?.[0];
                        const group = c?.DBClusterParameterGroup;
                        const params = group ? await aws('rds', 'describe-db-cluster-parameters', ['--db-cluster-parameter-group-name', group, '--query', `Parameters[?ParameterName=='${param}']`], { region: reg }) : [];
                        clusters.set(db.DBClusterIdentifier, { value: Array.isArray(params) ? params[0]?.ParameterValue : undefined, group });
                    }
                    const { value, group } = clusters.get(db.DBClusterIdentifier);
                    // Aurora engine defaults differ from RDS; an unset value is reported as unknown, not guessed.
                    tls = judgeTls({ value, isPg: false });
                    if (tls === 'not forced') add('AWS_RDS_TLS_NOT_FORCED', target, `${param} = ${value ?? '(engine default)'} in cluster parameter group ${group}.`);
                } else if (param) {
                    const group = db.DBParameterGroups?.[0]?.DBParameterGroupName;
                    const params = group ? await aws('rds', 'describe-db-parameters', ['--db-parameter-group-name', group, '--query', `Parameters[?ParameterName=='${param}']`], { region: reg }) : [];
                    const value = Array.isArray(params) ? params[0]?.ParameterValue : undefined;
                    tls = judgeTls({ value, isPg, major: parseInt(String(db.EngineVersion), 10) });
                    if (tls === 'not forced') add('AWS_RDS_TLS_NOT_FORCED', target, `${param} = ${value ?? '(engine default)'} in parameter group ${group}.`);
                }
                if (tls === 'unknown') out.notes.push(`${target}: ${param} uses the engine default, which varies by version; check that TLS is required.`);
                out.inventory.push({ asset: target, kind: 'rds', storageEncrypted: db.StorageEncrypted, ca: db.CACertificateIdentifier, tls });
            }
        });

        await section(`Load balancers (${reg})`, async () => {
            const lbs = (await aws('elbv2', 'describe-load-balancers', [], { region: reg })).LoadBalancers || [];
            for (const lb of lbs) {
                const listeners = (await aws('elbv2', 'describe-listeners', ['--load-balancer-arn', lb.LoadBalancerArn], { region: reg })).Listeners || [];
                for (const l of listeners.filter((x) => ['HTTPS', 'TLS'].includes(x.Protocol))) {
                    const target = `elb ${reg} ${lb.LoadBalancerName} :${l.Port}`;
                    out.inventory.push({ asset: target, kind: 'load-balancer-listener', sslPolicy: l.SslPolicy });
                    if (!/PQ/i.test(l.SslPolicy || '')) add('AWS_ELB_POLICY_NO_PQ', target, `SslPolicy ${l.SslPolicy}.`);
                }
            }
        });
    }
    return out;
}

/** 'forced' | 'not forced' | 'unknown'. PostgreSQL defaults rds.force_ssl to 1 from version 15. */
export function judgeTls({ value, isPg, major }) {
    if (value != null) return ['1', 'ON', 'on', 'true'].includes(String(value)) ? 'forced' : 'not forced';
    if (isPg) return major >= 15 ? 'forced' : 'not forced';
    return 'unknown';
}

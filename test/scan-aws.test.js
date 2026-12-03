import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { scanAws, makeAws } from '../src/scan-aws.js';

const rsaPem = generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ type: 'spki', format: 'pem' });
const ecPem = generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).publicKey.export({ type: 'spki', format: 'pem' });

function fakeAws(overrides = {}) {
    const calls = [];
    const responses = {
        'cloudfront list-distributions': { DistributionList: { Items: [{
            Id: 'E123', DomainName: 'd1.cloudfront.net', Aliases: { Items: ['example.com'] },
            ViewerCertificate: { ACMCertificateArn: 'arn:acm:1', MinimumProtocolVersion: 'TLSv1.2_2021' },
            Origins: { Items: [{ Id: 'api', DomainName: 'origin.example.com', CustomOriginConfig: { OriginProtocolPolicy: 'https-only', OriginSslProtocols: { Items: ['TLSv1.2'] } } }] },
        }] } },
        'acm list-certificates': { CertificateSummaryList: [{ DomainName: 'example.com', KeyAlgorithm: 'RSA-2048', InUse: true }] },
        'cloudfront list-public-keys': { PublicKeyList: { Items: [{ Id: 'KRSA', Name: 'old' }, { Id: 'KEC', Name: 'new' }] } },
        'cloudfront list-key-groups': { KeyGroupList: { Items: [{ KeyGroup: { KeyGroupConfig: { Name: 'signers', Items: ['KRSA', 'KEC'] } } }] } },
        'cloudfront get-public-key KRSA': { PublicKey: { PublicKeyConfig: { EncodedKey: rsaPem } } },
        'cloudfront get-public-key KEC': { PublicKey: { PublicKeyConfig: { EncodedKey: ecPem } } },
        'kms list-keys': { Keys: [{ KeyId: 'k1' }, { KeyId: 'k2' }, { KeyId: 'k3' }] },
        'kms describe-key k1': { KeyMetadata: { KeyId: 'k1', KeyManager: 'CUSTOMER', KeyState: 'Enabled', KeySpec: 'RSA_2048', KeyUsage: 'ENCRYPT_DECRYPT' } },
        'kms describe-key k2': { KeyMetadata: { KeyId: 'k2', KeyManager: 'CUSTOMER', KeyState: 'Enabled', KeySpec: 'SYMMETRIC_DEFAULT', KeyUsage: 'ENCRYPT_DECRYPT' } },
        'kms describe-key k3': { KeyMetadata: { KeyId: 'k3', KeyManager: 'AWS', KeyState: 'Enabled', KeySpec: 'SYMMETRIC_DEFAULT', KeyUsage: 'ENCRYPT_DECRYPT' } },
        'rds describe-db-instances': { DBInstances: [{ DBInstanceIdentifier: 'db1', Engine: 'postgres', EngineVersion: '16.4', StorageEncrypted: true, CACertificateIdentifier: 'rds-ca-rsa2048-g1', DBParameterGroups: [{ DBParameterGroupName: 'pg16' }] }] },
        'rds describe-db-parameters': [{ ParameterName: 'rds.force_ssl', ParameterValue: '1' }],
        'elbv2 describe-load-balancers': { LoadBalancers: [] },
        ...overrides,
    };
    const aws = async (service, op, args = []) => {
        if (!/^(list-|get-|describe-)/.test(op)) throw new Error('write call attempted');
        calls.push(`${service} ${op}`);
        const flag = ['--id', '--key-id'].find((f) => args.includes(f));
        const idArg = flag ? args[args.indexOf(flag) + 1] : undefined;
        const r = responses[`${service} ${op} ${idArg}`] ?? responses[`${service} ${op}`];
        if (r instanceof Error) throw r;
        if (r === undefined) throw new Error(`no fake for ${service} ${op}`);
        return r;
    };
    return { aws, calls };
}

test('maps AWS resources to findings', async () => {
    const { aws } = fakeAws();
    const out = await scanAws({ aws });
    const ids = out.findings.map((f) => f.rule).sort();
    assert.deepEqual(ids, ['AWS_ACM_RSA', 'AWS_CF_ORIGIN_CLASSICAL', 'AWS_CF_SIGNING_KEY_RSA', 'AWS_KMS_RSA_ENCRYPT', 'AWS_RDS_RSA_CA']);
    assert.ok(out.inventory.some((i) => i.kind === 'cloudfront-signing-key' && /^ec/.test(i.key)));
    assert.match(out.notes.join(' '), /1 enabled customer-managed symmetric/);
});

test('a permission error skips only that section', async () => {
    const { aws } = fakeAws({ 'kms list-keys': new Error('AccessDeniedException') });
    const out = await scanAws({ aws });
    assert.match(out.notes.join(' '), /KMS keys: skipped \(AccessDeniedException\)/);
    assert.ok(out.findings.some((f) => f.rule === 'AWS_ACM_RSA'));
});

test('old viewer policy and TLS not forced on RDS are flagged', async () => {
    const { aws } = fakeAws({
        'cloudfront list-distributions': { DistributionList: { Items: [{ Id: 'E9', DomainName: 'd9', ViewerCertificate: { CloudFrontDefaultCertificate: true }, Origins: { Items: [] } }] } },
        'rds describe-db-parameters': [{ ParameterName: 'rds.force_ssl', ParameterValue: '0' }],
    });
    const out = await scanAws({ aws });
    assert.ok(out.findings.some((f) => f.rule === 'AWS_CF_OLD_TLS_POLICY'));
    assert.ok(out.findings.some((f) => f.rule === 'AWS_RDS_TLS_NOT_FORCED'));
});

test('the real CLI wrapper refuses non-read-only operations', async () => {
    const aws = makeAws();
    await assert.rejects(aws('s3', 'rm', ['s3://bucket/x']), /refusing non-read-only/);
    await assert.rejects(aws('cloudfront', 'create-invalidation'), /refusing non-read-only/);
});

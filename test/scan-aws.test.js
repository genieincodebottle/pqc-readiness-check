import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { scanAws, makeAws, judgeTls } from '../src/scan-aws.js';

const rsaPem = generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ type: 'spki', format: 'pem' });
const ecPem = generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).publicKey.export({ type: 'spki', format: 'pem' });

function fakeAws(overrides = {}) {
    const calls = [];
    const responses = {
        'sts get-caller-identity': { Account: '123456789012' },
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
    const aws = async (service, op, args = [], opts = {}) => {
        if (!/^(list-|get-|describe-)/.test(op)) throw new Error('write call attempted');
        calls.push({ cmd: `${service} ${op}`, args, region: opts.region });
        const flag = ['--id', '--key-id'].find((f) => args.includes(f));
        const idArg = flag ? args[args.indexOf(flag) + 1] : undefined;
        const r = responses[`${service} ${op} ${idArg}`] ?? responses[`${service} ${op}`];
        if (r instanceof Error) throw r;
        if (r === undefined) throw new Error(`no fake for ${service} ${op}`);
        return typeof r === 'function' ? r(args, opts) : r;
    };
    return { aws, calls };
}

test('maps AWS resources to findings and masks the account id', async () => {
    const { aws } = fakeAws();
    const out = await scanAws({ aws });
    assert.deepEqual(out.findings.map((f) => f.rule).sort(), ['AWS_ACM_RSA', 'AWS_CF_ORIGIN_CLASSICAL', 'AWS_CF_SIGNING_KEY_RSA', 'AWS_KMS_RSA_ENCRYPT', 'AWS_RDS_RSA_CA']);
    assert.ok(out.inventory.some((i) => i.kind === 'cloudfront-signing-key' && /^ec/.test(i.key)));
    assert.match(out.notes.join(' '), /1234\*{6}12/);
    assert.ok(!out.notes.join(' ').includes('123456789012'));
});

test('ACM is asked for every key type (it lists only RSA-2048 otherwise)', async () => {
    const { aws, calls } = fakeAws();
    await scanAws({ aws });
    const acm = calls.find((c) => c.cmd === 'acm list-certificates');
    assert.ok(acm.args.join(' ').includes('EC_prime256v1') && acm.args.join(' ').includes('RSA_4096'));
});

test('regional services are scanned in every region; ACM always includes us-east-1', async () => {
    const { aws, calls } = fakeAws();
    await scanAws({ aws, regions: ['eu-west-1', 'ap-south-1'] });
    const regionsFor = (cmd) => calls.filter((c) => c.cmd === cmd).map((c) => c.region).sort();
    assert.deepEqual(regionsFor('kms list-keys'), ['ap-south-1', 'eu-west-1']);
    assert.deepEqual(regionsFor('acm list-certificates'), ['ap-south-1', 'eu-west-1', 'us-east-1']);
});

test('no credentials: one clear note, no further calls', async () => {
    const { aws, calls } = fakeAws({ 'sts get-caller-identity': new Error('Unable to locate credentials') });
    const out = await scanAws({ aws });
    assert.equal(out.findings.length, 0);
    assert.match(out.notes[0], /not scanned \(Unable to locate credentials\)/);
    assert.equal(calls.length, 1);
});

test('a permission error skips only that section', async () => {
    const { aws } = fakeAws({ 'kms list-keys': new Error('AccessDeniedException') });
    const out = await scanAws({ aws });
    assert.match(out.notes.join(' '), /KMS keys \(us-east-1\): skipped \(AccessDeniedException\)/);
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

test('Aurora reads TLS enforcement from the cluster parameter group, once per cluster', async () => {
    const { aws, calls } = fakeAws({
        'rds describe-db-instances': { DBInstances: ['a', 'b'].map((n) => ({ DBInstanceIdentifier: n, DBClusterIdentifier: 'c1', Engine: 'aurora-postgresql', EngineVersion: '15.4', StorageEncrypted: true, CACertificateIdentifier: 'rds-ca-ecc384-g1', DBParameterGroups: [{ DBParameterGroupName: 'inst' }] })) },
        'rds describe-db-clusters': { DBClusters: [{ DBClusterParameterGroup: 'cluster-pg' }] },
        'rds describe-db-cluster-parameters': [{ ParameterName: 'rds.force_ssl', ParameterValue: '0' }],
    });
    const out = await scanAws({ aws });
    assert.equal(out.findings.filter((f) => f.rule === 'AWS_RDS_TLS_NOT_FORCED').length, 2);
    assert.equal(calls.filter((c) => c.cmd === 'rds describe-db-cluster-parameters').length, 1);
    assert.ok(!calls.some((c) => c.cmd === 'rds describe-db-parameters'));
    assert.ok(!out.findings.some((f) => f.rule === 'AWS_RDS_RSA_CA'));
});

test('judgeTls: explicit values win; PostgreSQL 15+ defaults to forced; others unknown', () => {
    assert.equal(judgeTls({ value: '1', isPg: true, major: 13 }), 'forced');
    assert.equal(judgeTls({ value: 'OFF', isPg: false }), 'not forced');
    assert.equal(judgeTls({ value: null, isPg: true, major: 15 }), 'forced');
    assert.equal(judgeTls({ value: null, isPg: true, major: 14 }), 'not forced');
    assert.equal(judgeTls({ value: undefined, isPg: false }), 'unknown');
});

test('load balancer listeners without a PQ policy are flagged', async () => {
    const { aws } = fakeAws({
        'elbv2 describe-load-balancers': { LoadBalancers: [{ LoadBalancerName: 'web', LoadBalancerArn: 'arn:lb' }] },
        'elbv2 describe-listeners': { Listeners: [{ Protocol: 'HTTPS', Port: 443, SslPolicy: 'ELBSecurityPolicy-TLS13-1-2-2021-06' }, { Protocol: 'HTTP', Port: 80 }] },
    });
    const out = await scanAws({ aws });
    assert.deepEqual(out.findings.filter((f) => f.rule === 'AWS_ELB_POLICY_NO_PQ').map((f) => f.target), ['elb us-east-1 web :443']);
});

test('the real CLI wrapper refuses non-read-only operations', async () => {
    const aws = makeAws();
    await assert.rejects(aws('s3', 'rm', ['s3://bucket/x']), /refusing non-read-only/);
    await assert.rejects(aws('cloudfront', 'create-invalidation'), /refusing non-read-only/);
    await assert.rejects(aws('ec2', 'terminate-instances'), /refusing non-read-only/);
});

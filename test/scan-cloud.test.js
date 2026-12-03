// Kubernetes, Azure and GCP scanners with fake CLI runners, and the read-only guards.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { scanK8s, makeKubectl } from '../src/scan-k8s.js';
import { scanAzure, makeAz, oldTls } from '../src/scan-azure.js';
import { scanGcp, makeGcloud, kmsFamily, certKey } from '../src/scan-gcp.js';
import { commandWords } from '../src/cli-runner.js';

const rules = (r) => r.findings.map((f) => f.rule).sort();
const fake = (table) => async (args) => {
    const key = args.filter((a) => !a.startsWith('-')).join(' ');
    for (const [k, v] of Object.entries(table)) if (key === k || key.startsWith(`${k} `)) { if (v instanceof Error) throw v; return v; }
    throw new Error(`unexpected call: ${key}`);
};

test('read-only guards refuse writes before running anything', async () => {
    await assert.rejects(makeKubectl()(['delete', 'pod', 'x']), /refusing/);
    await assert.rejects(makeKubectl()(['apply', '-f', 'x.yaml']), /refusing/);
    await assert.rejects(makeKubectl()(['get', 'secrets', '-A']), /refusing/);
    await assert.rejects(makeAz()(['keyvault', 'key', 'create', '--name', 'x']), /refusing/);
    await assert.rejects(makeAz()(['webapp', 'config', 'set', '--min-tls-version', '1.0']), /refusing/);
    await assert.rejects(makeGcloud()(['compute', 'ssl-policies', 'delete', 'x']), /refusing/);
    await assert.rejects(makeGcloud()(['kms', 'keys', 'create', 'x']), /refusing/);
    assert.deepEqual(commandWords(['keyvault', 'key', 'list', '--vault-name', 'v']), ['keyvault', 'key', 'list']);
});

test('Kubernetes: cert-manager defaults, ingress-nginx settings and TLS hosts', async () => {
    const kubectl = fake({
        'config current-context': 'test-cluster',
        'get certificates.cert-manager.io': { items: [
            { metadata: { namespace: 'web', name: 'site' }, spec: { dnsNames: ['example.com'], issuerRef: { name: 'le' } } },
            { metadata: { namespace: 'web', name: 'api' }, spec: { privateKey: { algorithm: 'ECDSA', size: 256 } } },
        ] },
        'get configmaps': { items: [{ metadata: { namespace: 'ingress-nginx', name: 'ingress-nginx-controller' }, data: { 'ssl-protocols': 'TLSv1.1 TLSv1.2 TLSv1.3', 'ssl-ecdh-curve': 'X25519:secp384r1' } }] },
        'get ingress': { items: [{ spec: { tls: [{ hosts: ['example.com', 'api.example.com'] }] } }] },
    });
    const r = await scanK8s({ kubectl });
    assert.deepEqual(rules(r), ['K8S_CERT_RSA', 'K8S_INGRESS_TLS']);
    assert.match(r.findings[0].evidence, /cert-manager default RSA/);
    assert.ok(r.notes.some((n) => /pqc-check hosts example\.com api\.example\.com/.test(n)));
});

test('Kubernetes: no cluster access stops early with one note', async () => {
    const r = await scanK8s({ kubectl: async () => { throw new Error('kubectl CLI not found on PATH'); } });
    assert.equal(r.findings.length, 0);
    assert.match(r.notes[0], /not scanned \(kubectl CLI not found/);
});

test('oldTls understands every Azure spelling', () => {
    for (const v of ['TLS1_0', 'TLSv1_1', 'TLS10', '1.0', '1.1', 'TLSv1', 'TLSv1.1']) assert.equal(oldTls(v), true, v);
    for (const v of ['TLS1_2', '1.2', '1.3', 'TLSv1.2', 'TLS12', 'None', '', undefined]) assert.equal(oldTls(v), false, String(v));
});

test('Azure: TLS minimums, databases and Key Vault key types', async () => {
    const n = Buffer.concat([Buffer.from([0xc1]), Buffer.alloc(255, 1)]).toString('base64url');
    const az = fake({
        'account show': { id: '00000000-1111-2222-3333-444444444444' },
        'network application-gateway list': [{ name: 'agw', sslPolicy: { policyType: 'Predefined', policyName: 'AppGwSslPolicy20150501' } }, { name: 'agw2' }],
        'afd profile list': [{ name: 'fd', resourceGroup: 'rg' }],
        'afd custom-domain list': [{ hostName: 'www.example.com', tlsSettings: { minimumTlsVersion: 'TLS10', certificateType: 'ManagedCertificate' } }],
        'storage account list': [{ name: 'st1', minimumTlsVersion: 'TLS1_2' }, { name: 'st2', minimumTlsVersion: 'TLS1_0' }],
        'webapp list': [{ name: 'app', resourceGroup: 'rg' }],
        'webapp config show': { minTlsVersion: '1.2', scmMinTlsVersion: '1.0' },
        'sql server list': [{ name: 'sql1', minimalTlsVersion: '1.2' }],
        'postgres flexible-server list': [{ name: 'pg', resourceGroup: 'rg' }],
        'postgres flexible-server parameter show': { value: 'off' },
        'mysql flexible-server list': [],
        'keyvault list': [{ name: 'kv' }],
        'keyvault key list': [{ kid: 'https://kv.vault.azure.net/keys/sign', name: 'sign' }, { kid: 'https://kv.vault.azure.net/keys/cert', managed: true }],
        'keyvault key show': { key: { kty: 'RSA-HSM', n } },
        'keyvault certificate list': [{ id: 'https://kv.vault.azure.net/certificates/site', name: 'site' }],
        'keyvault certificate show': { policy: { keyProperties: { keyType: 'EC', curve: 'P-256' } } },
    });
    const r = await scanAzure({ az });
    assert.deepEqual(rules(r), ['AZURE_KEY_RSA', 'AZURE_TLS_OLD', 'AZURE_TLS_OLD', 'AZURE_TLS_OLD', 'AZURE_TLS_OLD', 'SQL_TLS_NOT_REQUIRED']);
    assert.ok(r.findings.find((f) => f.rule === 'AZURE_KEY_RSA').evidence.includes('2048 bits'));
    assert.ok(r.notes.some((n) => /agw2: no SSL policy/.test(n)));
    assert.ok(r.notes[0].includes('0000...4444'), 'subscription id is shortened');
    assert.ok(!JSON.stringify(r).includes('1111-2222'));
});

test('Azure: a missing permission skips one section, not the scan', async () => {
    const az = fake({
        'account show': { id: 'x' },
        'network application-gateway list': new Error('AuthorizationFailed'),
        'afd profile list': [], 'storage account list': [], 'webapp list': [], 'sql server list': [],
        'postgres flexible-server list': [], 'mysql flexible-server list': [], 'keyvault list': [],
    });
    const r = await scanAzure({ az });
    assert.ok(r.notes.some((n) => /Application Gateways: skipped \(AuthorizationFailed\)/.test(n)));
});

const pem = (t) => readFileSync(new URL(`./fixtures/cert-${t}.pem`, import.meta.url), 'utf8');

test('GCP: SSL policies, proxies, KMS algorithms and Cloud SQL', async () => {
    const gcloud = fake({
        'config get-value project': 'demo-project',
        'compute ssl-policies list': [{ name: 'old', selfLink: 'x/old', minTlsVersion: 'TLS_1_0', profile: 'COMPATIBLE' }, { name: 'good', selfLink: 'x/good', minTlsVersion: 'TLS_1_2', profile: 'MODERN' }],
        'compute target-https-proxies list': [{ name: 'p1', sslPolicy: 'x/good' }, { name: 'p2' }],
        'compute target-ssl-proxies list': [],
        'compute ssl-certificates list': [{ name: 'pending', type: 'MANAGED' }, { name: 'site-rsa', type: 'SELF_MANAGED', certificate: pem('rsa') }, { name: 'site-ec', type: 'SELF_MANAGED', certificate: pem('ec') }],
        'kms inventory list-keys': [
            { name: 'projects/demo-project/locations/global/keyRings/r/cryptoKeys/sign', purpose: 'ASYMMETRIC_SIGN', versionTemplate: { algorithm: 'RSA_SIGN_PSS_2048_SHA256' } },
            { name: 'projects/demo-project/locations/global/keyRings/r/cryptoKeys/pq', purpose: 'ASYMMETRIC_SIGN', versionTemplate: { algorithm: 'PQ_SIGN_ML_DSA_65' } },
            { name: 'projects/demo-project/locations/global/keyRings/r/cryptoKeys/sym', purpose: 'ENCRYPT_DECRYPT', versionTemplate: { algorithm: 'GOOGLE_SYMMETRIC_ENCRYPTION' } },
        ],
        'sql instances list': [{ name: 'db1', settings: { ipConfiguration: { sslMode: 'ENCRYPTED_ONLY' } } }, { name: 'db2', settings: { ipConfiguration: {} } }],
    });
    const r = await scanGcp({ gcloud });
    assert.deepEqual(rules(r), ['GCP_KEY_RSA', 'GCP_KEY_RSA', 'GCP_TLS_OLD', 'GCP_TLS_OLD', 'SQL_TLS_NOT_REQUIRED']);
    assert.ok(r.findings.some((f) => f.target === 'ssl-certificate site-rsa' && /RSA 2048-bit/.test(f.evidence)));
    assert.ok(r.findings.some((f) => f.target === 'https-proxy p2' && /default policy/.test(f.evidence)));
    assert.ok(r.notes.some((n) => /pending: certificate not yet issued/.test(n)));
    assert.equal(r.inventory.find((i) => i.asset.endsWith('/pq')).family, 'pq');
});

test('kmsFamily and certKey', () => {
    assert.equal(kmsFamily('RSA_DECRYPT_OAEP_3072_SHA256'), 'rsa');
    assert.equal(kmsFamily('EC_SIGN_P256_SHA256'), 'ec');
    assert.equal(kmsFamily('ML_KEM_768'), 'pq');
    assert.equal(kmsFamily('PQ_SIGN_SLH_DSA_SHA2_128S'), 'pq');
    assert.equal(kmsFamily('GOOGLE_SYMMETRIC_ENCRYPTION'), 'symmetric');
    assert.equal(certKey('not a certificate'), null);
    assert.deepEqual(certKey(pem('rsa')), { type: 'rsa', bits: 2048, curve: null });
    assert.deepEqual(certKey(pem('ec')), { type: 'ec', bits: null, curve: 'prime256v1' });
});

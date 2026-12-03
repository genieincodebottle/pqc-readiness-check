// Regression tests for edge cases found in review: each test names the defect it guards against.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import dgram from 'node:dgram';
import net from 'node:net';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { classifyHost, parseTarget, startTls } from '../src/scan-hosts.js';
import { buildQuery, queryDnskey, parseResolver, normaliseDomain, classifyDnssec, sameAddress } from '../src/scan-dnssec.js';
import { describeJwk, classifyJwks, normaliseJwksTarget, isInternalHost } from '../src/scan-jwks.js';
import { makeKubectl } from '../src/scan-k8s.js';
import { makeAz, scanAzure } from '../src/scan-azure.js';
import { makeGcloud } from '../src/scan-gcp.js';
import { quoteForCmd, mapLimit, checkArgs, friendlyError } from '../src/cli-runner.js';
import { scanGcp } from '../src/scan-gcp.js';
import { scanManifest, baseCodename, nodeImageProblem, parseImage } from '../src/scan-deps.js';
import { scanApache, scanEnvoy, rsaKxSuites, parseOpensslVersion, scanHaproxy } from '../src/scan-web.js';
import { scanVpnText } from '../src/scan-vpn.js';
import { classifySsh } from '../src/scan-ssh.js';
import { runChecks } from '../src/run.js';
import { parseArgs, main } from '../src/cli.js';

const rules = (r) => r.findings.map((f) => f.rule).sort();
const fail = { ok: false, error: 'ECONNRESET' };

test('a server that only speaks TLS 1.0/1.1 is reported, not called unreachable', () => {
    const cert = { subject: 'old', issuer: 'CA', validTo: 'Jan 1 2027', fingerprint: 'X', key: { type: 'RSA', bits: 1024 }, chain: [] };
    const c = classifyHost({ target: 'old:443', base: fail, hybrid: fail, rsaKx: fail, rsaCert: fail, legacy: { ok: true, protocol: 'TLSv1', cipher: 'AES128-SHA', cert } });
    assert.equal(c.inventory.reachable, true);
    assert.deepEqual(c.findings.map((f) => f.rule).sort(), ['CERT_RSA_WEAK', 'TLS_LEGACY_VERSION', 'TLS_NO_HYBRID_KEX']);
    assert.equal(c.inventory.protocol, 'TLSv1');
});

test('Ed25519 certificates are reported as elliptic-curve keys', () => {
    const cert = { issuer: 'CA', validTo: 'x', fingerprint: 'E', key: { type: 'EC', curve: 'Ed25519', bits: 256 }, chain: [] };
    const c = classifyHost({ target: 'ed:443', base: { ok: true, protocol: 'TLSv1.3', cert }, hybrid: fail, rsaKx: fail, legacy: fail, rsaCert: fail });
    const f = c.findings.find((x) => x.rule === 'CERT_ECDSA');
    assert.match(f.evidence, /Leaf key Ed25519/);
    assert.equal(c.inventory.certificates[0].key, 'Ed25519');
});

test('parseTarget drops the trailing dot and never echoes credentials', () => {
    assert.equal(parseTarget('example.com.').host, 'example.com');
    assert.throws(() => parseTarget('ftp://user:s3cret@host'), (e) => !e.message.includes('s3cret'));
    assert.throws(() => parseTarget('postgres://user:s3cret@bad host'), (e) => !e.message.includes('s3cret'));
});

test('STARTTLS: a bare "220" line (no text) ends an SMTP reply', async () => {
    const server = net.createServer((s) => { s.on('error', () => {}); s.write('220\r\n'); s.on('data', (d) => s.write(/^EHLO/.test(String(d)) ? '250-x\r\n250 STARTTLS\r\n' : '220\r\n')); });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    const sock = net.connect({ host: '127.0.0.1', port: server.address().port });
    try { await new Promise((r) => sock.once('connect', r)); await startTls(sock, 'smtp', 3000); } finally { sock.destroy(); server.close(); }
});

// ---------------------------------------------------------------- DNSSEC

function fakeResolver(handler) {
    const s = dgram.createSocket('udp4');
    s.on('message', (msg, rinfo) => handler(msg, rinfo, s));
    return new Promise((r) => s.bind(0, '127.0.0.1', () => r(s)));
}
const reply = (query, { rcode = 0, id } = {}) => {
    const b = Buffer.from(query.subarray(0, query.length - 11)); // drop the OPT record
    b.writeUInt16BE(id ?? query.readUInt16BE(0), 0); b.writeUInt16BE(0x8180 | rcode, 2); b.writeUInt16BE(0, 10);
    return b;
};

test('DNSSEC: SERVFAIL and REFUSED are errors, not "unsigned"', async () => {
    const s = await fakeResolver((m, r, sock) => sock.send(reply(m, { rcode: 2 }), r.port, r.address));
    try { await assert.rejects(queryDnskey('example.com', { resolver: `127.0.0.1:${s.address().port}`, timeoutMs: 2000 }), /SERVFAIL/); } finally { s.close(); }
});

test('DNSSEC: a stray datagram with the wrong ID is ignored, the real answer is used', async () => {
    const s = await fakeResolver((m, r, sock) => {
        sock.send(reply(m, { id: (m.readUInt16BE(0) + 1) & 0xffff }), r.port, r.address);
        setTimeout(() => sock.send(reply(m), r.port, r.address), 50);
    });
    try {
        const res = await queryDnskey('example.com', { resolver: `127.0.0.1:${s.address().port}`, timeoutMs: 2000 });
        assert.equal(res.rcode, 0);
        assert.equal(res.resolver, `127.0.0.1:${s.address().port}`);
    } finally { s.close(); }
});

test('DNSSEC: replies from link-local and IPv4-mapped addresses match their resolver', () => {
    assert.equal(sameAddress('fe80::5a04:4fff:febc:5b97%15', 'fe80::5a04:4fff:febc:5b97'), true);
    assert.equal(sameAddress('::ffff:192.168.1.1', '192.168.1.1'), true);
    assert.equal(sameAddress('FE80::1', 'fe80::1'), true);
    assert.equal(sameAddress('192.168.1.2', '192.168.1.1'), false);
});

test('DNSSEC: resolver formats, long labels and retired algorithms', () => {
    assert.deepEqual(parseResolver('1.1.1.1'), { host: '1.1.1.1', port: 53 });
    assert.deepEqual(parseResolver('1.1.1.1:5353'), { host: '1.1.1.1', port: 5353 });
    assert.deepEqual(parseResolver('[::1]:53'), { host: '::1', port: 53 });
    assert.deepEqual(parseResolver('2001:db8::1'), { host: '2001:db8::1', port: 53 });
    assert.throws(() => parseResolver('dns.google'), /IP address/);
    assert.throws(() => normaliseDomain(`${'a'.repeat(64)}.com`), /Bad domain/);
    assert.equal(normaliseDomain(`${'a'.repeat(63)}.com`).length, 67);
    assert.ok(buildQuery('example.com', 1).length > 12);
    assert.deepEqual(rules(classifyDnssec('d', { rcode: 0, keys: [{ flags: 257, algorithm: 3, bits: null }] })), ['DNSSEC_LEGACY_ALG']);
});

// ---------------------------------------------------------------- JWKS

test('JWKS: internal addresses, credentials and query strings', () => {
    for (const h of ['localhost', '127.0.0.1', '10.1.2.3', '172.16.0.1', '192.168.1.1', '169.254.169.254', '::1', '[::1]', 'fd00::1', 'fe80::1', '::ffff:127.0.0.1', '100.64.0.1']) assert.equal(isInternalHost(h), true, h);
    for (const h of ['8.8.8.8', 'login.example.com', '172.32.0.1', '2001:4860::8888']) assert.equal(isInternalHost(h), false, h);
    assert.equal(normaliseJwksTarget('https://user:pw@idp.example.com/realm/?a=b#x'), 'https://idp.example.com/realm');
    assert.throws(() => normaliseJwksTarget('ftp://idp.example.com'), /https/);
});

test('JWKS: an RSA key without a modulus is not a weak key, and junk entries are skipped', () => {
    assert.deepEqual(describeJwk({ kty: 'RSA' }), { family: 'RSA', detail: 'RSA (size unknown)', bits: null });
    const c = classifyJwks('j', [null, 'x', 7, { kty: 'RSA' }, { kty: 'EC', crv: 'P-256' }]);
    assert.deepEqual(rules(c), ['JWKS_EC', 'JWKS_RSA']);
    assert.ok(c.notes.some((n) => /3 entr/.test(n)));
});

// ---------------------------------------------------------------- cloud guards

test('kubectl guard: Secrets cannot be reached in any spelling, flags cannot smuggle words', async () => {
    const k = makeKubectl();
    for (const args of [['get', '-n', 'kube-system', 'secrets'], ['get', 'certificates,secrets', '-A'], ['get', 'secret/foo'], ['get', 'all,secrets'], ['get', 'Secrets.v1.'], ['get', 'secrets'], ['get', 'configmaps', 'secrets'], ['get', 'configmaps', '-n'], ['delete', 'pod', 'x'], ['get', 'configmaps', '--raw', '/api']]) {
        await assert.rejects(k(args), /refusing kubectl call/, args.join(' '));
    }
});

test('az and gcloud guards: exact read-only commands only', async () => {
    for (const args of [['group', 'delete', 'show'], ['keyvault', 'key', 'list', '--vault-name'], ['keyvault', 'key', 'list', '--vault-name', 'v', '--yes'], ['account', 'show', 'extra']]) {
        await assert.rejects(makeAz()(args), /refusing az call/, args.join(' '));
    }
    for (const args of [['compute', 'instances', 'delete', 'describe'], ['compute', 'ssl-policies', 'list', '--filter', 'x'], ['config', 'get-value', 'account']]) {
        await assert.rejects(makeGcloud()(args), /refusing gcloud call/, args.join(' '));
    }
    assert.throws(() => makeGcloud({ project: 'bad project; rm -rf' }), /not a GCP project id/);
    assert.equal(checkArgs(['keyvault', 'key', 'show', '--vault-name', 'v', '--name', 'k'], new Set(['keyvault key show']), { '--vault-name': false, '--name': false }), null);
});

test('cloud CLI errors become one readable line, without the signed-in account', () => {
    const disabled = 'ERROR: (gcloud.kms.inventory.list-keys) [someone@example.com] does not have permission to access projects instance [p]\n- \'@type\': type.googleapis.com/google.rpc.ErrorInfo\n  metadata:\n    serviceTitle: KMS Inventory API\n  reason: SERVICE_DISABLED\n[]';
    assert.equal(friendlyError(disabled, 1), 'KMS Inventory API is not enabled in this project');
    const denied = 'WARNING: something\nERROR: (gcloud.compute.ssl-policies.list) Some requests did not succeed: Required permission for user@corp.example.org\n';
    assert.equal(friendlyError(denied, 1), 'Some requests did not succeed: Required permission for [account]');
    assert.equal(friendlyError('', 3), 'exit code 3');
});

test('GCP: disabled APIs mean nothing to check, except KMS keys hidden behind a disabled inventory API', async () => {
    const run = (enabledApis) => scanGcp({ project: 'demo-project', gcloud: async (args) => {
        const key = args.filter((a) => !a.startsWith('-')).join(' ');
        if (key === 'services list') return enabledApis.map((n) => ({ config: { name: n } }));
        throw new Error(`should not be called: ${key}`);
    } });
    const none = await run([]);
    assert.ok(none.notes.some((n) => /Compute Engine API is not enabled.*no load balancer/.test(n)));
    assert.ok(none.notes.some((n) => /Cloud KMS API is not enabled.*no KMS keys/.test(n)));
    assert.ok(none.notes.some((n) => /Cloud SQL Admin API is not enabled/.test(n)));
    assert.ok(!none.notes.some((n) => /skipped|should not be called/.test(n)), none.notes.join('\n'));
});

test('GCP: with Cloud KMS on but its inventory API off, keys are found by walking locations and key rings', async () => {
    const r = await scanGcp({ project: 'demo-project', gcloud: async (args) => {
        const key = args.filter((a) => !a.startsWith('-')).join(' ');
        if (key === 'services list') return [{ config: { name: 'cloudkms.googleapis.com' } }];
        if (key === 'kms locations list') return [{ locationId: 'global' }, { locationId: 'us' }];
        if (key === 'kms keyrings list global') return [{ name: 'projects/demo-project/locations/global/keyRings/r1' }];
        if (key === 'kms keyrings list us') throw new Error('Permission denied');
        if (key === 'kms keys list global r1') return [
            { name: 'projects/demo-project/locations/global/keyRings/r1/cryptoKeys/sign', purpose: 'ASYMMETRIC_SIGN', versionTemplate: { algorithm: 'RSA_SIGN_PSS_2048_SHA256' } },
            { name: 'projects/demo-project/locations/global/keyRings/r1/cryptoKeys/disk', purpose: 'ENCRYPT_DECRYPT', versionTemplate: { algorithm: 'GOOGLE_SYMMETRIC_ENCRYPTION' } },
        ];
        throw new Error(`should not be called: ${key}`);
    } });
    assert.deepEqual(rules(r), ['GCP_KEY_RSA'], 'the RSA signing key is reported; the symmetric key is not');
    assert.equal(r.inventory.filter((i) => i.kind === 'gcp-kms-key').length, 2);
    assert.ok(r.notes.some((n) => /2 location\(s\) and 1 key ring/.test(n)));
    assert.ok(r.notes.some((n) => /1 location\(s\) or key ring\(s\) could not be read \(Permission denied\)/.test(n)));
});

test('Windows quoting: ordinary names pass, cmd.exe syntax is refused', () => {
    assert.equal(quoteForCmd('Visual Studio Enterprise'), '"Visual Studio Enterprise"');
    assert.equal(quoteForCmd('rg(prod) & co'), '"rg(prod) & co"');
    assert.equal(quoteForCmd('Résumé-rg'), '"Résumé-rg"');
    for (const bad of ['a"b', '%PATH%', 'a\nb']) assert.throws(() => quoteForCmd(bad), /refusing/);
});

test('mapLimit: one failing item does not stop the others', async () => {
    const seen = [], errors = [];
    await mapLimit([1, 2, 3, 4, 5], 2, async (n) => { if (n === 2) throw new Error('nope'); seen.push(n); }, (item, e) => errors.push([item, e.message]));
    assert.deepEqual(seen.sort(), [1, 3, 4, 5]);
    assert.deepEqual(errors, [[2, 'nope']]);
});

test('Azure: App Gateway policies follow Microsoft minimum TLS table, and one unreadable key does not hide the next vault', async () => {
    const calls = [];
    const az = async (args) => {
        const key = args.filter((a) => !a.startsWith('-')).join(' ');
        calls.push(key);
        if (key === 'account show') return { id: 'x' };
        if (key === 'network application-gateway list') return ['20150501', '20170401', '20170401S', '20220101', '20220101S'].map((p) => ({ name: `g${p}`, sslPolicy: { policyName: `AppGwSslPolicy${p}` } }));
        if (key === 'keyvault list') return [{ name: 'v1' }, { name: 'v2' }];
        if (key.startsWith('keyvault key list')) return [{ name: 'a' }, { name: 'b' }];
        if (key.startsWith('keyvault key show v1 a')) throw new Error('Forbidden');
        if (key.startsWith('keyvault key show')) return { key: { kty: 'EC', crv: 'P-256' } };
        return [];
    };
    const r = await scanAzure({ az });
    // 20150501 (TLS 1.0) and 20170401 (TLS 1.1) are old; 20170401S and both 2022 policies are TLS 1.2.
    assert.deepEqual(r.findings.filter((f) => f.rule === 'AZURE_TLS_OLD').map((f) => f.target).sort(), ['application-gateway g20150501', 'application-gateway g20170401']);
    assert.ok(calls.includes('keyvault key show v2 b'), 'vault v2 was still checked');
    assert.ok(r.notes.some((n) => /v1: 1 key\(s\) could not be read \(Forbidden\)/.test(n)));
});

test('reports record scanned paths relative to the working folder, never the full local path', async () => {
    const abs = join(process.cwd(), 'examples', 'sample-app');
    const r = await runChecks({ code: [abs] });
    assert.deepEqual(r.inputs.code, ['examples/sample-app']);
    const json = JSON.stringify(r);
    for (const form of [JSON.stringify(process.cwd()).slice(1, -1), process.cwd().replace(/\\/g, '/')]) assert.ok(!json.includes(form), `no absolute working-folder path (${form}) anywhere in the report`);
});

test('Azure: a missing Front Door CLI extension is explained, not reported as a failure', async () => {
    const az = async (args) => {
        const key = args.filter((a) => !a.startsWith('-')).join(' ');
        if (key === 'account show') return { id: 'x' };
        if (key.startsWith('afd')) throw new Error("'afd' is misspelled or not recognized by the system.");
        return [];
    };
    const r = await scanAzure({ az });
    assert.ok(r.notes.some((n) => /Front Door: not checked.*az extension add --name front-door/.test(n)));
    assert.ok(!r.notes.some((n) => /skipped/.test(n)), r.notes.join('\n'));
});

test('runChecks validates every option and every target before any network call', async () => {
    await assert.rejects(runChecks({ code: ['.'], concurrency: 'abc' }), /concurrency/);
    await assert.rejects(runChecks({ code: ['.'], concurrency: 0 }), /concurrency/);
    await assert.rejects(runChecks({ code: ['.'], dnsResolver: 8 }), /dnsResolver/);
    await assert.rejects(runChecks({ code: ['.'], k8s: 'x' }), /k8s must be/);
    await assert.rejects(runChecks({ code: ['.'], nginx: 'x' }), /nginx must be/);
    await assert.rejects(runChecks({ hosts: ['example.com'], ssh: ['bad host!'] }), /Bad SSH host/);
    await assert.rejects(runChecks({ hosts: ['example.com'], dnssec: ['bad domain'] }), /Bad domain/);
    await assert.rejects(runChecks({ hosts: ['example.com'], jwks: ['ftp://x'] }), /https/);
    await assert.rejects(runChecks({ hosts: ['example.com'], dnssec: ['example.com'], dnsResolver: 'dns.google' }), /IP address/);
    await assert.rejects(runChecks({ code: ['.'], exclude: [1] }), /exclude/);
});

// ---------------------------------------------------------------- dependencies and images

test('dependencies: name forms, table form, sections, BOM', () => {
    const r = (name, text) => scanManifest(name, text).map((h) => h.rule).sort();
    assert.deepEqual(r('Cargo.toml', '[dependencies]\npqc_kyber = "0.7"\n'), ['DEP_PQC_LIB']);
    assert.deepEqual(r('Cargo.toml', '[dependencies.rsa]\nversion = "0.9"\n'), ['DEP_CLASSICAL_CRYPTO_LIB']);
    assert.deepEqual(r('Cargo.toml', '[features]\nrsa = []\n[package]\nname = "x"\n'), []);
    assert.deepEqual(r('Cargo.toml', "[target.'cfg(unix)'.dev-dependencies]\nk256 = \"0.13\"\n"), ['DEP_CLASSICAL_CRYPTO_LIB']);
    assert.deepEqual(r('package.json', '﻿{"dependencies":{"node-forge":"1"}}'), ['DEP_CLASSICAL_CRYPTO_LIB']);
    assert.deepEqual(r('pyproject.toml', '[project]\nname = "x"\ndescription = "uses rsa and ecdsa"\ndependencies = [\n  "Liboqs_Python>=0.10",\n  "requests",\n]\n'), ['DEP_PQC_LIB']);
    assert.deepEqual(r('pyproject.toml', '[tool.poetry.dependencies]\npython = "^3.12"\nrsa = "^4.9"\n'), ['DEP_CLASSICAL_CRYPTO_LIB']);
    assert.deepEqual(r('Pipfile', '[packages]\necdsa = "*"\n[scripts]\nrsa = "python x.py"\n'), ['DEP_CLASSICAL_CRYPTO_LIB']);
    assert.deepEqual(r('setup.cfg', '[options]\ninstall_requires =\n    rsa>=4\n    requests\n[metadata]\ndescription = ecdsa\n'), ['DEP_CLASSICAL_CRYPTO_LIB']);
    assert.deepEqual(r('go.mod', 'module x\n\nrequire (\n\tgithub.com/cloudflare/circl v1.6.1\n)\n'), ['DEP_PQC_LIB']);
    assert.deepEqual(r('build.gradle', "implementation 'com.github.mwiede:jsch:0.2.20'\n"), ['DEP_CLASSICAL_CRYPTO_LIB']);
    assert.deepEqual(r('requirements.txt', '# rsa is mentioned in a comment\n-r base.txt\nrequests\n'), []);
});

test('Docker images: registry ports, point releases, and Node bundled OpenSSL', () => {
    assert.deepEqual(parseImage('registry:5000/team/node:20-bookworm@sha256:abc'), { name: 'node', tag: '20-bookworm' });
    assert.equal(baseCodename('registry:5000/python:3.12-bookworm'), 'bookworm');
    assert.equal(baseCodename('debian:12.5-slim'), 'bookworm');
    assert.equal(baseCodename('debian:trixie'), null, 'Debian 13 ships OpenSSL 3.5');
    assert.match(nodeImageProblem('node:20-bookworm'), /Node 20/);
    assert.match(nodeImageProblem('node:22.11-alpine'), /22\.11/);
    assert.equal(nodeImageProblem('node:22-bookworm'), null);
    assert.equal(nodeImageProblem('node:24-alpine'), null);
    assert.equal(nodeImageProblem('node:lts'), null);
    const hits = scanManifest('Dockerfile', 'FROM node:24-bookworm\nFROM node:18\nFROM scratch\n');
    assert.deepEqual(hits.map((h) => h.line), [2], 'node:24-bookworm uses Node bundled OpenSSL, not Debian 12');
});

// ---------------------------------------------------------------- web and VPN configs

test('web configs: openssl version strings, continuations, comments, -kRSA, minified JSON', () => {
    assert.equal(parseOpensslVersion('OpenSSL 3.5.0 8 Apr 2025'), '3.5.0');
    assert.equal(parseOpensslVersion('nonsense'), null);
    const ha = (v) => rules(scanHaproxy({ configText: 'frontend f\n  bind :443 ssl crt x.pem\n', opensslVersion: v }));
    assert.deepEqual(ha('OpenSSL 3.5.0 8 Apr 2025'), ['WEB_RSA_KX_CIPHERS']);
    assert.ok(ha('OpenSSL 3.0.13 30 Jan 2024').includes('WEB_TLS_LIB_NO_MLKEM'));
    assert.ok(scanHaproxy({ configText: 'frontend f\n  bind :443 ssl\n', opensslVersion: 'garbage' }).notes.some((n) => /could not read an OpenSSL version/.test(n)));
    const apache = scanApache({ configText: '<VirtualHost *:443>\nSSLEngine on\nSSLProtocol -all +TLSv1.2\nSSLCipherSuite ECDHE+AESGCM:\\\n    AES128-SHA\n</VirtualHost>\n' });
    assert.ok(rules(apache).includes('WEB_RSA_KX_CIPHERS'), 'continued line is read');
    assert.deepEqual(rules(scanEnvoy({ configText: 'tls_params:\n  # tls_minimum_protocol_version: TLSv1_0\n  tls_minimum_protocol_version: TLSv1_2 # was TLSv1_0\n' })), []);
    assert.deepEqual(rsaKxSuites('DEFAULT:-kRSA'), []);
    assert.deepEqual(rules(scanEnvoy({ configText: '{"a":{"common_tls_context":{"tls_params":{"tls_minimum_protocol_version":"TLSv1_1","cipher_suites":["AES128-SHA"],"ecdh_curves":["P-256"]}}}}' })), ['WEB_GROUPS_PINNED', 'WEB_LEGACY_PROTOCOLS', 'WEB_RSA_KX_CIPHERS']);
});

test('VPN: strongSwan suffixed integrity names are weak', () => {
    assert.ok(rules(scanVpnText('conn a\n  esp=aes128-sha1_160\n  ike=aes256-md5_128-modp2048!\n', 'ipsec.conf')).includes('VPN_WEAK_CRYPTO'));
    assert.equal(scanVpnText('conn a\n  ike=aes256-sha256-modp2048\n', 'ipsec.conf').findings.filter((f) => f.rule === 'VPN_WEAK_CRYPTO').length, 0);
});

test('SSH: certificate forms of ssh-rsa are SHA-1, and banners are sanitised', () => {
    const r = classifySsh('s', { ok: true, banner: 'SSH-2.0-Evil\x1b[31mRed', kexinit: { kex: ['curve25519-sha256'], hostKeys: ['ssh-rsa-cert-v01@openssh.com'] } });
    assert.ok(rules(r).includes('SSH_HOSTKEY_SHA1'));
    assert.ok(!r.inventory.software.includes('\x1b'));
});

// ---------------------------------------------------------------- CLI

test('CLI: flags take no value, and config lists accept a single string', async () => {
    assert.throws(() => parseArgs(['code', '--json=false']), /takes no value/);
    const dir = mkdtempSync(join(tmpdir(), 'pqc-cfg-'));
    writeFileSync(join(dir, 'a.js'), "crypto.publicEncrypt(k, b);\n");
    writeFileSync(join(dir, 'c.json'), JSON.stringify({ code: '.' }));
    writeFileSync(join(dir, 'bad.json'), JSON.stringify({ code: 5 }));
    const w = process.stderr.write; process.stderr.write = () => true;
    try {
        assert.equal(await main(['all', '--config', join(dir, 'c.json'), '--no-ignore', '--out', join(dir, 'r')]), 0);
        await assert.rejects(main(['all', '--config', join(dir, 'bad.json'), '--no-ignore', '--out', join(dir, 'r')]), /"code" must be a string or a list/);
        writeFileSync(join(dir, 'broken.json'), '{ nope');
        await assert.rejects(main(['all', '--config', join(dir, 'broken.json'), '--no-ignore']), /not valid JSON/);
        // --out c with --config c.json would overwrite the config with the report.
        await assert.rejects(main(['all', '--config', join(dir, 'c.json'), '--no-ignore', '--out', join(dir, 'c')]), /would overwrite the --config file/);
        await assert.rejects(main(['code', dir, '--no-ignore', '--out', join(dir, 'r'), '--baseline', join(dir, 'r.json')]), /would overwrite the --baseline file/);
    } finally { process.stderr.write = w; }
});

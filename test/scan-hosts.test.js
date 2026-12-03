import { test } from 'node:test';
import assert from 'node:assert/strict';
import { classifyHost, parseTarget, checkRuntime } from '../src/scan-hosts.js';

const cert = (key, fingerprint = 'AA') => ({ subject: 'example.com', issuer: 'Example CA', validTo: 'Jan 1 2027', fingerprint, key, chain: [] });
const RSA = cert({ type: 'RSA', bits: 2048 }, 'RSA1');
const EC = cert({ type: 'EC', curve: 'prime256v1', bits: 256 }, 'EC1');
const ok = (extra = {}) => ({ ok: true, protocol: 'TLSv1.3', cipher: 'TLS_AES_128_GCM_SHA256', authorized: true, cert: RSA, ...extra });
const refused = (error = 'ERR_SSL_SSL/TLS_ALERT_HANDSHAKE_FAILURE') => ({ ok: false, error });
const probe = (p) => ({ target: 'example.com:443', hybrid: ok(), rsaKx: refused('ECONNRESET'), legacy: refused(), base: ok(), rsaCert: ok(), ...p });
const rules = (c) => c.findings.map((f) => f.rule).sort();

test('parseTarget: schemes, paths, ports, IPv4 and IPv6', () => {
    assert.deepEqual(parseTarget('https://Example.com/path?q=1'), { host: 'example.com', port: 443, proto: 'https' });
    assert.deepEqual(parseTarget('example.com:8443'), { host: 'example.com', port: 8443, proto: 'https' });
    assert.deepEqual(parseTarget('192.0.2.10:443'), { host: '192.0.2.10', port: 443, proto: 'https' });
    assert.deepEqual(parseTarget('[2001:db8::1]:8443'), { host: '2001:db8::1', port: 8443, proto: 'https' });
    assert.deepEqual(parseTarget('2001:db8::1'), { host: '2001:db8::1', port: 443, proto: 'https' });
});

test('parseTarget: STARTTLS and other TLS protocols get their default ports', () => {
    assert.deepEqual(parseTarget('smtp://mail.example.com'), { host: 'mail.example.com', port: 25, proto: 'smtp' });
    assert.deepEqual(parseTarget('submission://mail.example.com'), { host: 'mail.example.com', port: 587, proto: 'submission' });
    assert.deepEqual(parseTarget('imap://mail.example.com:1143'), { host: 'mail.example.com', port: 1143, proto: 'imap' });
    assert.deepEqual(parseTarget('postgres://db.example.com'), { host: 'db.example.com', port: 5432, proto: 'postgres' });
    assert.deepEqual(parseTarget('imaps://mail.example.com'), { host: 'mail.example.com', port: 993, proto: 'imaps' });
    assert.throws(() => parseTarget('ftp://example.com'), /scheme|protocol/i);
});

test('parseTarget rejects bad input', () => {
    for (const bad of ['', '   ', 'example.com:0', 'example.com:70000', 'exa mple.com', 'bad_host!.com', 'host:abc']) {
        assert.throws(() => parseTarget(bad), Error, bad);
    }
});

test('a modern edge: hybrid accepted, RSA kx and legacy refused, RSA cert', () => {
    const c = classifyHost(probe());
    assert.deepEqual(rules(c), ['CERT_RSA', 'TLS_HYBRID_OK']);
    assert.equal(c.inventory.hybridKeyExchange, true);
});

test('an old server: no hybrid, RSA key transport and TLS 1.1 accepted, EC cert', () => {
    const c = classifyHost(probe({
        hybrid: refused(), rsaKx: ok({ protocol: 'TLSv1.2', cipher: 'TLS_RSA_WITH_AES_128_GCM_SHA256', cert: EC }),
        legacy: ok({ protocol: 'TLSv1.1', cert: EC }), base: ok({ cert: EC }), rsaCert: refused(),
    }));
    assert.deepEqual(rules(c), ['CERT_ECDSA', 'TLS_LEGACY_VERSION', 'TLS_NO_HYBRID_KEX', 'TLS_RSA_KEY_TRANSPORT']);
});

test('dual-certificate server: the RSA certificate is reported too', () => {
    const c = classifyHost(probe({ base: ok({ cert: EC }), rsaCert: ok({ cert: RSA }) }));
    assert.deepEqual(rules(c), ['CERT_ECDSA', 'CERT_RSA', 'TLS_HYBRID_OK']);
    assert.match(c.findings.find((f) => f.rule === 'CERT_RSA').evidence, /only accept RSA signatures/);
    assert.equal(c.inventory.certificates.length, 2);
});

test('same certificate from both handshakes is reported once', () => {
    const c = classifyHost(probe({ base: ok({ cert: RSA }), rsaCert: ok({ cert: RSA }) }));
    assert.equal(c.findings.filter((f) => f.rule === 'CERT_RSA').length, 1);
});

test('short RSA keys are a separate, higher-severity finding', () => {
    const c = classifyHost(probe({ base: ok({ cert: cert({ type: 'RSA', bits: 1024 }, 'W') }), rsaCert: refused() }));
    assert.ok(rules(c).includes('CERT_RSA_WEAK'));
});

test('client-side errors and timeouts are reported as not tested, not as findings', () => {
    const c = classifyHost(probe({
        legacy: { ok: false, error: 'ERR_SSL_NO_PROTOCOLS_AVAILABLE', clientSide: true },
        hybrid: { ok: false, error: 'timeout', timeout: true },
    }));
    assert.ok(!rules(c).includes('TLS_LEGACY_VERSION'));
    assert.ok(!rules(c).includes('TLS_NO_HYBRID_KEX'));
    assert.match(c.untestable.join(' '), /TLS 1.0\/1.1/);
    assert.match(c.untestable.join(' '), /timed out/);
});

test('unreachable host produces no findings', () => {
    const down = refused('ENOTFOUND');
    const c = classifyHost({ target: 'down:443', hybrid: down, rsaKx: down, legacy: down, base: down, rsaCert: down });
    assert.equal(c.findings.length, 0);
    assert.equal(c.inventory.reachable, false);
});

test('runtime check reads the bundled OpenSSL version', () => {
    const r = checkRuntime();
    assert.equal(typeof r.ok, 'boolean');
    assert.ok(r.openssl);
});

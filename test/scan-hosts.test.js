import { test } from 'node:test';
import assert from 'node:assert/strict';
import { classifyHost, parseTarget, checkRuntime } from '../src/scan-hosts.js';

const rsaCert = { subject: 'example.com', issuer: 'Example CA', validTo: 'Jan 1 2027', key: { type: 'RSA', bits: 2048 }, chain: [] };
const ecCert = { ...rsaCert, key: { type: 'EC', curve: 'prime256v1', bits: 256 } };
const ok = (extra = {}) => ({ ok: true, protocol: 'TLSv1.3', cipher: 'TLS_AES_128_GCM_SHA256', authorized: true, cert: rsaCert, ...extra });
const refused = (error = 'ERR_SSL_SSL/TLS_ALERT_HANDSHAKE_FAILURE') => ({ ok: false, error });

test('parseTarget handles scheme, path and port', () => {
    assert.deepEqual(parseTarget('https://example.com/path'), { host: 'example.com', port: 443 });
    assert.deepEqual(parseTarget('example.com:8443'), { host: 'example.com', port: 8443 });
});

test('a modern edge: hybrid accepted, RSA kx and legacy refused, RSA cert', () => {
    const c = classifyHost({ target: 'example.com:443', hybrid: ok(), rsaKx: refused('ECONNRESET'), legacy: refused(), base: ok() });
    assert.deepEqual(c.findings.map((f) => f.rule).sort(), ['CERT_RSA', 'TLS_HYBRID_OK']);
    assert.equal(c.inventory.hybridKeyExchange, true);
});

test('an old server: no hybrid, RSA key transport and TLS 1.1 accepted, EC cert', () => {
    const c = classifyHost({
        target: 'old.example:443',
        hybrid: refused(),
        rsaKx: ok({ protocol: 'TLSv1.2', cipher: 'TLS_RSA_WITH_AES_128_GCM_SHA256', cert: ecCert }),
        legacy: ok({ protocol: 'TLSv1.1', cert: ecCert }),
        base: ok({ cert: ecCert }),
    });
    assert.deepEqual(c.findings.map((f) => f.rule).sort(), ['CERT_ECDSA', 'TLS_LEGACY_VERSION', 'TLS_NO_HYBRID_KEX', 'TLS_RSA_KEY_TRANSPORT']);
});

test('client-side errors are reported as not tested, not as findings', () => {
    const c = classifyHost({ target: 'x:443', hybrid: ok(), rsaKx: refused(), legacy: { ok: false, error: 'ERR_SSL_NO_PROTOCOLS_AVAILABLE', clientSide: true }, base: ok() });
    assert.ok(!c.findings.some((f) => f.rule === 'TLS_LEGACY_VERSION'));
    assert.match(c.untestable.join(' '), /TLS 1.0\/1.1/);
});

test('unreachable host produces no findings', () => {
    const c = classifyHost({ target: 'down:443', hybrid: refused('timeout'), rsaKx: refused('timeout'), legacy: refused('timeout'), base: refused('timeout') });
    assert.equal(c.findings.length, 0);
    assert.equal(c.inventory.reachable, false);
});

test('runtime check reads the bundled OpenSSL version', () => {
    const r = checkRuntime();
    assert.equal(typeof r.ok, 'boolean');
    assert.ok(r.openssl);
});

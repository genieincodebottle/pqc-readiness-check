import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { scanNginx, parseNginx, opensslFromNginxV } from '../src/scan-nginx.js';

const fixture = readFileSync(new URL('./fixtures/nginx-T.txt', import.meta.url), 'utf8');

test('parses http directives and server blocks from nginx -T output', () => {
    const { http, servers } = parseNginx(fixture);
    assert.match(http.ssl_protocols, /TLSv1 TLSv1.1/);
    assert.equal(servers.length, 2);
    assert.deepEqual(servers[1].listens, ['443 ssl http2']);
    assert.equal(servers[1].directives.ssl_protocols, 'TLSv1.2 TLSv1.3');
});

test('a legacy http-level line that every TLS server overrides is a note, not a finding', () => {
    const out = scanNginx({ configText: fixture, opensslVersion: '3.5.4' });
    assert.ok(!out.findings.some((f) => f.rule === 'NGINX_LEGACY_PROTOCOLS'));
    assert.match(out.notes.join(' '), /applies to nothing today/);
});

test('OpenSSL 3.0.2 cannot do ML-KEM; default ciphers allow RSA key transport', () => {
    const out = scanNginx({ configText: fixture, nginxV: 'nginx version: nginx/1.18.0\nbuilt with OpenSSL 3.0.2 15 Mar 2022' });
    const ids = out.findings.map((f) => f.rule).sort();
    assert.deepEqual(ids, ['NGINX_OPENSSL_NO_MLKEM', 'NGINX_RSA_KX_CIPHERS']);
});

test('server without its own ssl_protocols inherits the legacy http line', () => {
    const cfg = fixture.replace('    ssl_protocols TLSv1.2 TLSv1.3;\n', '');
    const out = scanNginx({ configText: cfg, opensslVersion: '3.5.0' });
    assert.ok(out.findings.some((f) => f.rule === 'NGINX_LEGACY_PROTOCOLS' && /http level/.test(f.evidence)));
});

test('ECDHE-only ciphers and a curve list with the hybrid group pass', () => {
    const cfg = fixture.replace('ssl_protocols TLSv1.2 TLSv1.3;', 'ssl_protocols TLSv1.2 TLSv1.3; ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256; ssl_ecdh_curve X25519MLKEM768:X25519;');
    const out = scanNginx({ configText: cfg, opensslVersion: '3.5.0' });
    assert.deepEqual(out.findings, []);
});

test('pinned curves without the hybrid group are flagged', () => {
    const cfg = fixture.replace('ssl_protocols TLSv1.2 TLSv1.3;', 'ssl_protocols TLSv1.2 TLSv1.3; ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256; ssl_ecdh_curve X25519:prime256v1;');
    const out = scanNginx({ configText: cfg, opensslVersion: '3.5.0' });
    assert.deepEqual(out.findings.map((f) => f.rule), ['NGINX_CURVE_PINNED']);
});

test('reads the running OpenSSL version from nginx -V', () => {
    assert.equal(opensslFromNginxV('built with OpenSSL 3.0.2 15 Mar 2022\nrunning with OpenSSL 3.0.13 30 Jan 2024'), '3.0.13');
});

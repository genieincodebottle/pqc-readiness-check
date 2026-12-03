import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { scanNginx, parseNginx, opensslFromNginxV, tokenize, splitDump } from '../src/scan-nginx.js';

const fixture = readFileSync(new URL('./fixtures/nginx-T.txt', import.meta.url), 'utf8');
const ids = (out) => out.findings.map((f) => f.rule).sort();

test('splits an nginx -T dump into files and inlines includes', () => {
    assert.deepEqual(splitDump(fixture).map((f) => f.path), ['/etc/nginx/nginx.conf', '/etc/nginx/sites-enabled/app']);
    const { http, servers } = parseNginx(fixture);
    assert.match(http.ssl_protocols, /TLSv1 TLSv1.1/);
    assert.equal(servers.length, 2);
    assert.deepEqual(servers[1].listens, ['443 ssl http2']);
    assert.equal(servers[1].directives.ssl_protocols, 'TLSv1.2 TLSv1.3');
});

test('a legacy http-level line that every TLS server overrides is a note, not a finding', () => {
    const out = scanNginx({ configText: fixture, opensslVersion: '3.5.4' });
    assert.ok(!ids(out).includes('NGINX_LEGACY_PROTOCOLS'));
    assert.match(out.notes.join(' '), /applies to nothing today/);
});

test('OpenSSL 3.0.2 cannot do ML-KEM; default ciphers allow RSA key transport', () => {
    const out = scanNginx({ configText: fixture, nginxV: 'nginx version: nginx/1.18.0\nbuilt with OpenSSL 3.0.2 15 Mar 2022' });
    assert.deepEqual(ids(out), ['NGINX_OPENSSL_NO_MLKEM', 'NGINX_RSA_KX_CIPHERS']);
});

test('server without its own ssl_protocols inherits the legacy http line', () => {
    const cfg = fixture.replace('    ssl_protocols TLSv1.2 TLSv1.3;\n', '');
    const out = scanNginx({ configText: cfg, opensslVersion: '3.5.0' });
    assert.ok(out.findings.some((f) => f.rule === 'NGINX_LEGACY_PROTOCOLS' && /http level/.test(f.evidence)));
});

test('settings from a file included INSIDE a server block apply to that server (certbot style)', () => {
    const dump = `# configuration file /etc/nginx/nginx.conf:
http { ssl_protocols TLSv1 TLSv1.1 TLSv1.2; include /etc/nginx/sites-enabled/*; }
# configuration file /etc/nginx/sites-enabled/site:
server { listen 443 ssl; server_name a.example; include /etc/letsencrypt/options-ssl-nginx.conf; }
server { listen 443 ssl; server_name b.example; }
# configuration file /etc/letsencrypt/options-ssl-nginx.conf:
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ciphers "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256";
`;
    const out = scanNginx({ configText: dump, opensslVersion: '3.5.0' });
    const legacy = out.findings.filter((f) => f.rule === 'NGINX_LEGACY_PROTOCOLS').map((f) => f.target);
    assert.deepEqual(legacy, ['nginx: server b.example']); // only the server without the include
    assert.ok(!out.findings.some((f) => f.rule === 'NGINX_RSA_KX_CIPHERS' && f.target.includes('a.example')));
});

test('ssl_protocols not set anywhere falls back to the nginx default and is flagged', () => {
    const out = scanNginx({ configText: 'http { server { listen 443 ssl; server_name x.example; } }', opensslVersion: '3.5.0' });
    assert.ok(out.findings.some((f) => f.rule === 'NGINX_LEGACY_PROTOCOLS' && /not set/.test(f.evidence)));
});

test('stream (TCP) TLS servers are checked too', () => {
    const out = scanNginx({ configText: 'stream { server { listen 5432 ssl; ssl_protocols TLSv1.1 TLSv1.2; } }', opensslVersion: '3.5.0' });
    assert.ok(out.findings.some((f) => f.rule === 'NGINX_LEGACY_PROTOCOLS' && /stream server/.test(f.target)));
});

test('ECDHE-only ciphers and a group list with the hybrid pass', () => {
    const cfg = fixture.replace('ssl_protocols TLSv1.2 TLSv1.3;', 'ssl_protocols TLSv1.2 TLSv1.3; ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256; ssl_ecdh_curve X25519MLKEM768:X25519;');
    assert.deepEqual(scanNginx({ configText: cfg, opensslVersion: '3.5.0' }).findings, []);
});

test('pinned groups without the hybrid are flagged, via ssl_ecdh_curve or ssl_conf_command', () => {
    for (const line of ['ssl_ecdh_curve X25519:prime256v1;', 'ssl_conf_command Groups X25519:prime256v1;']) {
        const cfg = fixture.replace('ssl_protocols TLSv1.2 TLSv1.3;', `ssl_protocols TLSv1.2 TLSv1.3; ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256; ${line}`);
        assert.deepEqual(ids(scanNginx({ configText: cfg, opensslVersion: '3.5.0' })), ['NGINX_CURVE_PINNED'], line);
    }
});

test('tokenizer respects quotes, comments and ${var}, and never hangs on unbalanced input', () => {
    const t = tokenize(`log_format x '{"a":"$b"}'; # comment { }
return 301 https://\${host}$request_uri;
set $v "\${unclosed`);
    assert.equal(t[0].name, 'log_format');
    assert.equal(t[0].args[1], '{"a":"$b"}');
    assert.equal(t[1].args[1], 'https://${host}$request_uri');
    assert.ok(!t.some((s) => s.t === 'open'));
});

test('empty input is a clear error', () => {
    assert.throws(() => scanNginx({ configText: '' }), /needs configText/);
});

test('reads the running OpenSSL version from nginx -V', () => {
    assert.equal(opensslFromNginxV('built with OpenSSL 3.0.2 15 Mar 2022\nrunning with OpenSSL 3.0.13 30 Jan 2024'), '3.0.13');
    assert.equal(opensslFromNginxV(null), null);
});

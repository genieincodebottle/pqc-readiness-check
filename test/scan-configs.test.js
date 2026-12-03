// Apache, HAProxy, Envoy, VPN configs and dependency manifests.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { scanApache, scanHaproxy, scanEnvoy, apacheProtocols, rsaKxSuites } from '../src/scan-web.js';
import { scanVpnText, scanVpn, vpnKind } from '../src/scan-vpn.js';
import { scanManifest, baseCodename, manifestKind } from '../src/scan-deps.js';
import { scanCode } from '../src/scan-code.js';

const rules = (r) => r.findings.map((f) => f.rule).sort();

test('rsaKxSuites: OpenSSL cipher strings that allow RSA key transport', () => {
    assert.deepEqual(rsaKxSuites('ECDHE+AESGCM:ECDHE+CHACHA20'), []);
    assert.deepEqual(rsaKxSuites('HIGH:!aNULL:!MD5:!kRSA'), []);
    assert.deepEqual(rsaKxSuites('ECDHE-RSA-AES128-GCM-SHA256:AES256-GCM-SHA384'), ['AES256-GCM-SHA384']);
    assert.deepEqual(rsaKxSuites('HIGH:!aNULL'), ['HIGH']);
    assert.deepEqual(rsaKxSuites('TLS_AES_256_GCM_SHA384'), []);
});

test('apacheProtocols follows Apache +/- semantics', () => {
    assert.deepEqual(apacheProtocols('all -SSLv3 -TLSv1 -TLSv1.1'), ['TLSv1.2', 'TLSv1.3']);
    assert.deepEqual(apacheProtocols('-all +TLSv1.2 +TLSv1.3'), ['TLSv1.2', 'TLSv1.3']);
    assert.deepEqual(apacheProtocols('TLSv1.2'), ['TLSv1.2']);
});

const APACHE = `
SSLProtocol all -SSLv3
<VirtualHost *:443>
    ServerName old.example.com
    SSLEngine on
    SSLCipherSuite HIGH:!aNULL
    SSLOpenSSLConfCmd Groups X25519:prime256v1
</VirtualHost>
<VirtualHost *:443>
    ServerName new.example.com
    SSLEngine on
    SSLProtocol -all +TLSv1.2 +TLSv1.3
    SSLCipherSuite ECDHE+AESGCM:ECDHE+CHACHA20
    SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519
</VirtualHost>
<VirtualHost *:80>
    ServerName plain.example.com
</VirtualHost>
`;

test('Apache: per-vhost protocols, ciphers and groups', () => {
    const r = scanApache({ configText: APACHE, opensslVersion: '3.0.13' });
    const by = (name) => r.findings.filter((f) => f.target.includes(name)).map((f) => f.rule).sort();
    assert.deepEqual(by('old.example.com'), ['WEB_GROUPS_PINNED', 'WEB_LEGACY_PROTOCOLS', 'WEB_RSA_KX_CIPHERS']);
    assert.deepEqual(by('new.example.com'), []);
    assert.ok(rules(r).includes('WEB_TLS_LIB_NO_MLKEM'));
    assert.equal(r.inventory.length, 2, 'the port 80 vhost is not a TLS vhost');
    assert.throws(() => scanApache({ configText: '' }));
});

const HAPROXY = `
global
    ssl-default-bind-options ssl-min-ver TLSv1.2
    ssl-default-bind-ciphers ECDHE+AESGCM
frontend web
    bind :443 ssl crt /etc/haproxy/site.pem curves X25519:P-256
    bind :8443 ssl crt /etc/haproxy/site.pem ssl-min-ver TLSv1.0 ciphers AES128-SHA:ECDHE+AESGCM
    bind :80
`;

test('HAProxy: bind lines inherit global defaults and override them', () => {
    const r = scanHaproxy({ configText: HAPROXY, opensslVersion: '3.5.1' });
    const by = (port) => r.findings.filter((f) => f.target.includes(port)).map((f) => f.rule).sort();
    assert.deepEqual(by(':443'), ['WEB_GROUPS_PINNED']);
    assert.deepEqual(by(':8443'), ['WEB_LEGACY_PROTOCOLS', 'WEB_RSA_KX_CIPHERS']);
    assert.equal(r.inventory.length, 2);
    assert.ok(!rules(r).includes('WEB_TLS_LIB_NO_MLKEM'));
});

const ENVOY_YAML = `
static_resources:
  listeners:
  - filter_chains:
    - transport_socket:
        typed_config:
          common_tls_context:
            tls_params:
              tls_minimum_protocol_version: TLSv1_0
              cipher_suites:
              - ECDHE-RSA-AES128-GCM-SHA256
              - AES128-SHA
              ecdh_curves:
              - X25519
              - P-256
`;

test('Envoy: YAML and JSON TLS parameters', () => {
    assert.deepEqual(rules(scanEnvoy({ configText: ENVOY_YAML })), ['WEB_GROUPS_PINNED', 'WEB_LEGACY_PROTOCOLS', 'WEB_RSA_KX_CIPHERS']);
    const json = JSON.stringify({ common_tls_context: { tls_params: { tls_minimum_protocol_version: 'TLSv1_2', ecdh_curves: ['X25519MLKEM768', 'X25519'] } } }, null, 2);
    assert.deepEqual(rules(scanEnvoy({ configText: json })), []);
    assert.match(scanEnvoy({ configText: 'admin: {}' }).notes[0], /no TLS context/);
});

const SWANCTL = `
connections {
    pq {
        proposals = aes256-sha256-x25519-ke1_mlkem768
        children { net { esp_proposals = aes256gcm16-x25519-ke1_mlkem768 } }
    }
}
`;
const IPSEC_CONF = `
conn old
    ike=aes128-sha1-modp1024!
    esp=aes128-sha1
`;
const WG = `
[Interface]
PrivateKey = aGlkZGVuLXByaXZhdGUta2V5LXZhbHVlLWZvci10ZXN0cw=
[Peer]
PublicKey = cGVlcm9uZS1wdWJsaWMta2V5LXZhbHVlLWZvci10ZXN0cw=
PresharedKey = c2VjcmV0LXByZXNoYXJlZC1rZXktdmFsdWUtdGVzdHM=
Endpoint = vpn1.example.com:51820
[Peer]
PublicKey = cGVlcnR3by1wdWJsaWMta2V5LXZhbHVlLWZvci10ZXN0cw=
Endpoint = vpn2.example.com:51820
`;
const OVPN = `
client
dev tun
remote vpn.example.com 1194
tls-version-min 1.0
cipher BF-CBC
<key>
-----BEGIN PRIVATE KEY-----
secret
-----END PRIVATE KEY-----
</key>
`;

test('VPN: strongSwan, WireGuard and OpenVPN', () => {
    assert.equal(vpnKind(WG), 'wireguard');
    assert.equal(vpnKind(OVPN), 'openvpn');
    assert.equal(vpnKind(SWANCTL), 'strongswan');
    assert.deepEqual(rules(scanVpnText(SWANCTL, 'swanctl.conf')), ['VPN_PQ_OK']);
    assert.deepEqual(rules(scanVpnText(IPSEC_CONF, 'ipsec.conf')), ['VPN_NO_PQ_KEX', 'VPN_WEAK_CRYPTO', 'VPN_WEAK_CRYPTO']);
    const wg = scanVpnText(WG, 'wg0.conf');
    assert.deepEqual(rules(wg), ['VPN_NO_PQ_KEX', 'VPN_PQ_OK']);
    const ovpn = scanVpnText(OVPN, 'client.ovpn');
    assert.deepEqual(rules(ovpn), ['VPN_NO_PQ_KEX', 'VPN_WEAK_CRYPTO', 'VPN_WEAK_CRYPTO']);
    assert.deepEqual(rules(scanVpnText('client\nremote x 1194\ntls-crypt ta.key\n', 'a.ovpn')), ['VPN_PQ_OK']);
    assert.match(scanVpnText('hello', 'x.conf').notes[0], /not recognised/);
});

test('VPN: key material never appears in the output', () => {
    const all = JSON.stringify([scanVpnText(WG, 'wg0.conf'), scanVpnText(OVPN, 'client.ovpn')]);
    for (const secret of ['aGlkZGVu', 'c2VjcmV0', 'BEGIN PRIVATE KEY', '\nsecret']) assert.ok(!all.includes(secret), secret);
});

test('VPN: folders are scanned for .conf and .ovpn files', () => {
    const dir = mkdtempSync(join(tmpdir(), 'pqc-vpn-'));
    writeFileSync(join(dir, 'wg0.conf'), WG);
    writeFileSync(join(dir, 'client.ovpn'), OVPN);
    writeFileSync(join(dir, 'notes.txt'), 'ignored');
    const r = scanVpn([dir, join(dir, 'missing.conf')]);
    assert.equal(r.inventory.length, 2);
    assert.ok(r.notes.some((n) => /missing\.conf: cannot read/.test(n)));
});

test('dependencies: classical and post-quantum libraries per ecosystem', () => {
    const pkg = JSON.stringify({ dependencies: { 'node-forge': '^1', '@noble/post-quantum': '^0.4', express: '^5' } }, null, 2);
    assert.deepEqual(scanManifest('package.json', pkg).map((h) => h.rule).sort(), ['DEP_CLASSICAL_CRYPTO_LIB', 'DEP_PQC_LIB']);
    assert.deepEqual(scanManifest('requirements.txt', 'rsa==4.9\nrequests\n').map((h) => [h.rule, h.line]), [['DEP_CLASSICAL_CRYPTO_LIB', 1]]);
    assert.deepEqual(scanManifest('go.mod', 'module x\n\ngo 1.24\n').map((h) => h.rule), ['DEP_PQC_LIB']);
    assert.deepEqual(scanManifest('go.mod', 'module x\n\ngo 1.22\n'), []);
    assert.deepEqual(scanManifest('package.json', '{not json'), []);
    assert.equal(manifestKind('README.md'), null);
});

test('Dockerfiles: base images whose OpenSSL cannot do ML-KEM', () => {
    assert.equal(baseCodename('node:22-bookworm-slim'), 'bookworm');
    assert.equal(baseCodename('ubuntu:22.04'), 'jammy');
    assert.equal(baseCodename('docker.io/library/debian:12'), 'bookworm');
    assert.equal(baseCodename('ubuntu:latest'), null);
    assert.equal(baseCodename('alpine:3.22'), null);
    const hits = scanManifest('Dockerfile', 'ARG BASE=node:22\nFROM $BASE AS a\nFROM --platform=linux/amd64 python:3.12-bookworm\nFROM ubuntu:latest\n');
    assert.deepEqual(hits.map((h) => [h.rule, h.line]), [['DOCKER_BASE_NO_MLKEM', 3]]);
});

test('scanCode picks up manifests next to source files', () => {
    const dir = mkdtempSync(join(tmpdir(), 'pqc-deps-'));
    writeFileSync(join(dir, 'package.json'), JSON.stringify({ dependencies: { jsrsasign: '^11' } }, null, 2));
    writeFileSync(join(dir, 'Dockerfile'), 'FROM node:20-bullseye\n');
    const r = scanCode([dir]);
    const found = r.findings.map((f) => f.rule);
    assert.ok(found.includes('DEP_CLASSICAL_CRYPTO_LIB'), found.join());
    assert.ok(found.includes('DOCKER_BASE_NO_MLKEM'), found.join());
});

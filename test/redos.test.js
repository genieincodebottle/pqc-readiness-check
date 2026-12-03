// Crafted input must not make the scanners slow (regular-expression denial of service).
// Each case uses the shape CodeQL reported, at 100,000 characters, and must finish fast.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseOpensslVersion, scanHaproxy, scanEnvoy } from '../src/scan-web.js';
import { scanVpnText, redactInlineBlocks } from '../src/scan-vpn.js';
import { parseSshTarget, classifySsh } from '../src/scan-ssh.js';
import { parseNginx } from '../src/scan-nginx.js';
import { parseTarget } from '../src/scan-hosts.js';
import { normaliseDomain } from '../src/scan-dnssec.js';
import { scanManifest } from '../src/scan-deps.js';
import { buildMarkdown } from '../src/report.js';

const N = 100_000;
const LIMIT_MS = 1500; // generous for slow CI machines; quadratic behaviour takes minutes here
const quick = (name, fn) => {
    const t = process.hrtime.bigint();
    try { fn(); } catch { /* rejecting bad input is fine; it just has to be fast */ }
    const ms = Number(process.hrtime.bigint() - t) / 1e6;
    assert.ok(ms < LIMIT_MS, `${name} took ${ms.toFixed(0)} ms`);
};

test('config scanners stay fast on crafted lines', () => {
    quick('openssl version digits', () => parseOpensslVersion('0'.repeat(N)));
    quick('haproxy comment', () => scanHaproxy({ configText: `#${' #'.repeat(N / 2)} x` }));
    quick('haproxy global value', () => scanHaproxy({ configText: `global\nssl-default-bind-curves ${' '.repeat(N)} ` }));
    quick('envoy comment', () => scanEnvoy({ configText: `#${' #'.repeat(N / 2)} x` }));
    quick('envoy inline list', () => scanEnvoy({ configText: `ecdh_curves: \\[${'[a'.repeat(N / 2)}` }));
    quick('nginx main path', () => parseNginx(`# configuration file ${'.'.repeat(N)}:\nhttp {}\n`));
});

test('VPN scanners stay fast on crafted lines', () => {
    quick('strongswan comment', () => scanVpnText(`conn a\n${'#'.repeat(N)} `, 'ipsec.conf'));
    quick('strongswan proposal', () => scanVpnText(`conn a\nike=${' '.repeat(N)} `, 'ipsec.conf'));
    quick('wireguard comment', () => scanVpnText(`[Interface]\nPrivateKey = x\n[Peer]\n${'#'.repeat(N)} `, 'wg0.conf'));
    quick('openvpn unclosed blocks', () => scanVpnText(`client\n${'<ca>'.repeat(N / 4)}`, 'a.ovpn'));
    // and the block redaction keeps line numbers and hides unclosed key material
    assert.equal(redactInlineBlocks('a\n<key>\nsecret\n</key>\nb'), 'a\nkey-inline\n\n\nb');
    assert.equal(redactInlineBlocks('a\n<key>\nsecret-without-end'), 'a\nkey-inline\n');
});

test('target parsers and SSH classification stay fast on crafted input', () => {
    quick('ssh target', () => parseSshTarget('/'.repeat(N)));
    quick('ssh weak kex names', () => classifySsh('s', { ok: true, banner: 'SSH-2.0-x', kexinit: { kex: [`gss--sha1-${'-sha1-'.repeat(N / 6)}`], hostKeys: [] } }));
    quick('tls target', () => parseTarget('#'.repeat(N)));
    quick('dnssec domain', () => normaliseDomain('#'.repeat(N)));
});

test('dependency manifests stay fast on crafted lines', () => {
    quick('go.mod comment', () => scanManifest('go.mod', `require (\n${'//'.repeat(N / 2)} \n)`));
    quick('Cargo comment', () => scanManifest('Cargo.toml', `[dependencies]\n${'#'.repeat(N)} `));
    quick('Pipfile comment', () => scanManifest('Pipfile', `[packages]\n${'#'.repeat(N)} `));
    quick('pyproject key', () => scanManifest('pyproject.toml', `[project]\n-=${' '.repeat(N)} `));
    quick('pyproject comment', () => scanManifest('pyproject.toml', `#${' #'.repeat(N / 2)} `));
});

test('Markdown tables escape backslashes before pipes', () => {
    const f = { id: 'CERT_RSA', title: 'T', severity: 'medium', target: 'a\\|b', evidence: 'e', impact: 'i', breaks: [], mitigation: [], refs: [], notes: [], fingerprint: '0'.repeat(16) };
    const md = buildMarkdown({ generatedAt: 'now', version: 'x', runtime: { node: 'n', openssl: 'o' }, inputs: {}, summary: { counts: { critical: 0, high: 0, medium: 1, low: 0, info: 0 }, worst: 'medium' }, scenarios: { quantum: { description: 'q', exposures: 0, recordedDataExposed: 0, forgeryOrImpersonation: 0 }, factoring: { description: 'f', exposures: 0, recordedDataExposed: 0, forgeryOrImpersonation: 0 }, dlog: { description: 'd', exposures: 0, recordedDataExposed: 0, forgeryOrImpersonation: 0 }, classical: { description: 'c', exposures: 0, recordedDataExposed: 0, forgeryOrImpersonation: 0 } }, mosca: { shelfLifeYears: 1, migrationYears: 1, total: 2, horizonYear: 2035, yearsToHorizon: 9, atRisk: false }, plan: [], findings: [], suppressed: [{ ...f, suppressedBy: { reason: 'r', until: null } }], inventory: [], notes: [] });
    const row = md.split('\n').find((l) => l.includes('a\\\\\\|b'));
    assert.ok(row, 'target cell is a\\\\\\|b (escaped backslash, then escaped pipe)');
    assert.equal(row.split(/(?<!\\)\|/).length, 7, 'the row still has exactly 5 cells');
});

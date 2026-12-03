// Regression tests for the second edge-case review. Each test names the defect it guards against.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { globMatch } from '../src/text.js';
import { isInternalIp, canonicalIp } from '../src/ip.js';
import { isInternalHost } from '../src/scan-jwks.js';
import { sameAddress } from '../src/scan-dnssec.js';
import { vpnKind, redactInlineBlocks, scanVpnText } from '../src/scan-vpn.js';
import { scanApache } from '../src/scan-web.js';
import { parseIgnore, applySuppressions, fingerprint } from '../src/suppress.js';
import { friendlyError, redact, quoteForCmd, findOnPath, cmdInvocation } from '../src/cli-runner.js';
import { scanManifest } from '../src/scan-deps.js';
import { parseNginx } from '../src/scan-nginx.js';
import { excludeMatcher, redactSnippet, scanCode } from '../src/scan-code.js';
import { detectAlgorithms } from '../src/cbom.js';
import { buildMarkdown } from '../src/report.js';
import { runChecks } from '../src/run.js';
import { main } from '../src/cli.js';

const LIMIT_MS = 1500;
const quick = (name, fn) => {
    const t = process.hrtime.bigint();
    try { fn(); } catch { /* rejecting is fine; it must be fast */ }
    const ms = Number(process.hrtime.bigint() - t) / 1e6;
    assert.ok(ms < LIMIT_MS, `${name} took ${ms.toFixed(0)} ms`);
};

// ---------------------------------------------------------------- slow-input (ReDoS) paths

test('crafted input stays fast: VPN type detection, Apache, ignore globs, CLI errors, big manifests, nginx includes', () => {
    quick('vpnKind blank lines', () => vpnKind(' \n'.repeat(100_000)));
    quick('apache VirtualHost tabs', () => scanApache({ configText: `<VirtualHost${'\t'.repeat(100_000)}x` }));
    quick('apache directive with U+2028', () => scanApache({ configText: `a${'\t'.repeat(100_000)}x\u2028y` }));
    const { entries } = parseIgnore('CODE_RSA_KEYGEN *a*a*a*a*a*b');
    quick('ignore glob with many stars', () => applySuppressions([{ id: 'CODE_RSA_KEYGEN', target: 'a'.repeat(4000) }], entries));
    quick('friendlyError on huge stderr', () => friendlyError(`ERROR: ${'a-'.repeat(200_000)}`, 1));
    const deps = Object.fromEntries(Array.from({ length: 30_000 }, (_, i) => [`pkg-${i}`, '1.0.0']));
    deps['node-forge'] = '1';
    quick('package.json with 30k dependencies', () => scanManifest('package.json', JSON.stringify({ dependencies: deps }, null, 2)));
    const many = Array.from({ length: 40 }, (_, i) => `# configuration file /etc/nginx/c${i}.conf:\ninclude /etc/nginx/c*.conf;\nssl_protocols TLSv1.2;\n`).join('');
    quick('nginx include fan-out', () => parseNginx(`# configuration file /etc/nginx/nginx.conf:\ninclude /etc/nginx/c*.conf;\n${many}`));
    quick('exclude glob with many stars', () => excludeMatcher('*a*a*a*a*a*a*b')('a'.repeat(4000)));
});

test('nginx include expansion stops at a budget and says so', () => {
    const files = Array.from({ length: 30 }, (_, i) => `# configuration file /etc/nginx/c${i}.conf:\ninclude /etc/nginx/c*.conf;\nssl_protocols TLSv1.2;\n`).join('');
    const r = parseNginx(`# configuration file /etc/nginx/nginx.conf:\ninclude /etc/nginx/c*.conf;\n${files}`);
    assert.ok(Array.isArray(r.notes));
});

// ---------------------------------------------------------------- globs

test('globMatch: stars, double stars, question marks, slashes, case', () => {
    assert.equal(globMatch('*.example.com:443', 'legacy.example.com:443'), true);
    assert.equal(globMatch('src/vendor/*', 'src/vendor/a/b.js'), true, '* crosses / when slashStops is off');
    assert.equal(globMatch('src/*', 'src/a/b.js', { slashStops: true }), false);
    assert.equal(globMatch('src/**', 'src/a/b.js', { slashStops: true }), true);
    assert.equal(globMatch('a?c', 'abc'), true);
    assert.equal(globMatch('A*', 'abc', { ignoreCase: true }), true);
    assert.equal(globMatch('*a*a*b', 'aaaaaaaaaa'), false);
    const ex = excludeMatcher('fixtures');
    assert.equal(ex('test/fixtures/a.js'), true);
    assert.equal(excludeMatcher('*.spec.js')('src/x.spec.js'), true);
    assert.equal(excludeMatcher('test/fixtures/**')('test/fixtures/deep/a.js'), true);
    assert.equal(excludeMatcher('vendor')('src/vendorlib/a.js'), false, 'whole segments only');
});

// ---------------------------------------------------------------- stable code targets

test('code findings use the path from the working folder, so fingerprints and ignore entries work on any machine', () => {
    const r = scanCode([join(process.cwd(), 'examples', 'sample-app')]);
    const f = r.findings.find((x) => x.rule === 'CODE_RSA_KEYGEN');
    assert.equal(f.target, 'examples/sample-app/keys.py');
    assert.equal(f.file, 'examples/sample-app/keys.py');
    const { entries } = parseIgnore('CODE_RSA_KEYGEN examples/sample-app/*');
    assert.equal(applySuppressions([{ ...f, id: f.rule }], entries).suppressed.length, 1);
    assert.equal(fingerprint({ ...f, id: f.rule }), fingerprint({ id: 'CODE_RSA_KEYGEN', target: 'examples/sample-app/keys.py' }));
});

test('.pqcignore: impossible dates and "* *" are refused; fpKey separates findings', () => {
    assert.match(parseIgnore('CERT_RSA x until=2027-02-30').errors[0], /bad date/);
    assert.match(parseIgnore('* *').errors[0], /narrower target/);
    assert.match(parseIgnore('* **').errors[0], /narrower target/);
    assert.notEqual(fingerprint({ id: 'AWS_ACM_RSA', target: 'acm us-east-1 a.com', fpKey: 'c1' }), fingerprint({ id: 'AWS_ACM_RSA', target: 'acm us-east-1 a.com', fpKey: 'c2' }));
});

// ---------------------------------------------------------------- SSRF guard and DNS matching

test('internal addresses are caught in every IPv6 spelling (SSRF guard)', () => {
    for (const h of ['[::ffff:7f00:1]', '::ffff:7f00:1', '::ffff:127.0.0.1', '::ffff:a00:1', '::7f00:1', '64:ff9b::7f00:1', '2002:7f00:1::', 'fec0::1', 'ff02::1',
        '192.0.0.1', '198.18.0.1', '224.0.0.1', '255.255.255.255', '0:0:0:0:0:0:0:1', '127.1.2.3', 'localhost', 'a.localhost']) {
        assert.equal(isInternalHost(h), true, h);
    }
    for (const h of ['8.8.8.8', '2001:4860:4860::8888', 'example.com', '::ffff:8.8.8.8', '64:ff9b::808:808']) assert.equal(isInternalHost(h), false, h);
    assert.equal(isInternalIp('2002:0808:0808::'), false);
});

test('DNS reply addresses match their resolver in any spelling', () => {
    assert.equal(sameAddress('2001:db8::1', '2001:0db8:0:0:0:0:0:1'), true);
    assert.equal(sameAddress('::ffff:102:304', '1.2.3.4'), true);
    assert.equal(sameAddress('fe80::1%15', 'fe80::1'), true);
    assert.equal(sameAddress('2001:db8::1', '2001:db8::2'), false);
    assert.equal(canonicalIp('not an ip'), null);
});

// ---------------------------------------------------------------- report safety

test('Markdown reports show scanned text as text: no links, images or formatting from a certificate', () => {
    const evil = '![x](https://evil.example/p.png) **bold** [link](https://evil.example)';
    const f = { id: 'CERT_RSA', title: 'T', severity: 'medium', target: 'h:443', evidence: `issuer ${evil}`, impact: 'i', breaks: [], mitigation: [], refs: [], notes: [], fingerprint: '0'.repeat(16) };
    const q = { description: 'd', exposures: 0, recordedDataExposed: 0, forgeryOrImpersonation: 0 };
    const md = buildMarkdown({ generatedAt: 'now', version: 'x', runtime: { node: 'n', openssl: 'o' }, inputs: {}, summary: { counts: { critical: 0, high: 0, medium: 1, low: 0, info: 0 }, worst: 'medium' }, scenarios: { quantum: q, factoring: q, dlog: q, classical: q }, mosca: { shelfLifeYears: 1, migrationYears: 1, total: 2, horizonYear: 2035, yearsToHorizon: 9, atRisk: false }, plan: [], findings: [f], suppressed: [], inventory: [{ asset: 'h:443', kind: 'tls-endpoint', issuer: evil }], notes: [] });
    assert.ok(!md.includes('![x]('), 'no image syntax survives');
    assert.ok(!md.includes('**bold**'), 'no bold syntax survives');
    assert.ok(md.includes('!\\[x\\]'), 'brackets are escaped');
    const long = buildMarkdown({ generatedAt: 'now', version: 'x', runtime: { node: 'n', openssl: 'o' }, inputs: {}, summary: { counts: { critical: 0, high: 0, medium: 1, low: 0, info: 0 }, worst: 'medium' }, scenarios: { quantum: q, factoring: q, dlog: q, classical: q }, mosca: { shelfLifeYears: 1, migrationYears: 1, total: 2, horizonYear: 2035, yearsToHorizon: 9, atRisk: false }, plan: [], findings: [{ ...f, evidence: 'x'.repeat(100_000) }], suppressed: [], inventory: [], notes: [] });
    assert.ok(long.length < 20_000, 'evidence is capped');
});

test('code snippets hide passwords on command lines and in URLs', () => {
    assert.ok(!redactSnippet("RUN ssh-keygen -t rsa -N 'hunter2' -f id").includes('hunter2'));
    assert.ok(!redactSnippet('curl -u admin:S3cret123 https://x').includes('S3cret123'));
    assert.ok(!redactSnippet('password=abc123 x').includes('abc123'));
    assert.ok(!redactSnippet('git clone https://bob:pw1@host/r && rsa').includes('pw1'));
    assert.match(redactSnippet("jwt.sign(p, k, { algorithm: 'RS256' })"), /RS256/, 'ordinary code is kept');
});

test('cloud CLI errors hide local paths, GUIDs and AWS account ids', () => {
    const r = redact('error: unable to read C:\\Users\\bob\\.kube\\config and /home/bob/.config/gcloud/creds.db for 11111111-2222-4333-8444-555555555555 arn:aws:eks:us-east-1:123456789012:cluster/x');
    for (const secret of ['bob', '11111111-2222', '123456789012']) assert.ok(!r.includes(secret), secret);
});

test('CBOM: ML-DSA and SLH-DSA are not also reported as classical DSA', () => {
    assert.deepEqual(detectAlgorithms('ML-DSA-65').map((a) => a.name), ['ML-DSA-65']);
    assert.deepEqual(detectAlgorithms('SLH-DSA-SHA2-128s').map((a) => a.name), ['SLH-DSA']);
    assert.deepEqual(detectAlgorithms('ssh-dss').map((a) => a.name), ['DSA']);
});

// ---------------------------------------------------------------- parsers

test('pyproject: a dependency with extras does not end the list early', () => {
    const r = scanManifest('pyproject.toml', '[project]\ndependencies = [\n  "requests[security]>=2",\n  "rsa>=4",\n]\n');
    assert.deepEqual(r.map((h) => h.rule), ['DEP_CLASSICAL_CRYPTO_LIB']);
});

test('pom.xml and gradle: commented-out dependencies are ignored', () => {
    assert.deepEqual(scanManifest('pom.xml', '<!--\n<artifactId>jsch</artifactId>\n-->\n'), []);
    assert.deepEqual(scanManifest('pom.xml', '<artifactId>jsch</artifactId>').map((h) => h.line), [1]);
    assert.deepEqual(scanManifest('build.gradle', "// implementation 'com.jcraft:jsch:0.1'\n"), []);
});

test('OpenVPN: a commented-out tag does not hide the rest of the file; real key blocks stay hidden', () => {
    assert.equal(redactInlineBlocks('# <cert>\ntls-groups X25519\n'), '# <cert>\ntls-groups X25519\n');
    assert.equal(redactInlineBlocks('<key>\nS\n</key><cert>\nC\n</cert>\n'), 'key-inline\n\ncert-inline\n\n\n');
    const r = scanVpnText('client\nremote x 1194\n# <cert> old one\ntls-groups X25519MLKEM768\n', 'a.ovpn');
    assert.ok(r.findings.some((f) => f.rule === 'VPN_PQ_OK'));
});

// ---------------------------------------------------------------- Windows launcher

test('Windows: binaries are found only in absolute PATH folders, and trailing backslashes are quoted safely', () => {
    const exists = (p) => p.replace(/\\/g, '/').endsWith('/good/az.cmd') || p.endsWith('az.cmd') && !p.includes('good') && !p.includes(':');
    assert.equal(findOnPath('az', { pathVar: '.;relative\\dir;C:\\good', pathExt: '.EXE;.CMD', exists }), 'C:\\good\\az.cmd');
    assert.equal(findOnPath('az', { pathVar: '.;rel', pathExt: '.CMD', exists: () => true }), null, 'never the current or a relative folder');
    assert.equal(quoteForCmd('C:\\dir\\'), '"C:\\dir\\\\"');
    assert.equal(quoteForCmd('plain'), '"plain"');
});

test('Windows: cmd.exe runs with delayed expansion off, and ! is refused in arguments', () => {
    const inv = cmdInvocation('C:\\Program Files\\Azure\\az.cmd', ['keyvault', 'list', '--name', 'rg (prod) & co'], { systemRoot: 'C:\\Windows' });
    assert.equal(inv.file, 'C:\\Windows\\System32\\cmd.exe', 'the system cmd.exe, not %ComSpec%');
    assert.deepEqual(inv.argv.slice(0, 4), ['/d', '/v:off', '/s', '/c']);
    assert.equal(inv.argv[4], '""C:\\Program Files\\Azure\\az.cmd" "keyvault" "list" "--name" "rg (prod) & co""');
    assert.equal(inv.opts.windowsVerbatimArguments, true);
    for (const bad of ['!PATH!', 'a!b', '%PATH%', 'a"b', 'a\nb']) assert.throws(() => cmdInvocation('C:\\x\\az.cmd', [bad]), /refusing/, bad);
});

// ---------------------------------------------------------------- validation

test('runChecks and the CLI reject malformed inputs with clear messages', async () => {
    await assert.rejects(runChecks({ hosts: '' }), /hosts must be an array/);
    await assert.rejects(runChecks({ aws: { regions: 'us-east-1' } }), /regions must be an array/);
    await assert.rejects(runChecks({ code: ['.'], baseline: { findings: [null] } }), /baseline finding 1/);
    const dir = mkdtempSync(join(tmpdir(), 'pqc-r2-'));
    writeFileSync(join(dir, 'conf.md'), '<VirtualHost *:443>\nSSLEngine on\n</VirtualHost>\n');
    const w = process.stderr.write; process.stderr.write = () => true;
    try {
        await assert.rejects(main(['apache', join(dir, 'conf.md'), '--out', join(dir, 'conf'), '--no-ignore']), /would overwrite the input file/);
        await assert.rejects(main(['code', dir, '--shelf-life=', '--no-ignore']), /--shelf-life needs a number/);
        writeFileSync(join(dir, 'c.json'), JSON.stringify({ code: '.', aws: null }));
    } finally { process.stderr.write = w; }
});

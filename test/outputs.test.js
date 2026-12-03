// Fingerprints, .pqcignore, baseline, and the SARIF, CBOM, HTML and summary outputs.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, readFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fingerprint, parseIgnore, applySuppressions, compareBaseline } from '../src/suppress.js';
import { buildSarif } from '../src/sarif.js';
import { buildCbom, detectAlgorithms } from '../src/cbom.js';
import { buildHtml } from '../src/html.js';
import { buildSummary, buildMarkdown } from '../src/report.js';
import { runChecks } from '../src/run.js';
import { main } from '../src/cli.js';

const F = (id, target, severity = 'high', extra = {}) => ({ id, rule: id, target, severity, title: id, evidence: 'e', impact: 'i', breaks: ['quantum'], harvest: true, mitigation: [], refs: [], notes: [], source: 'hosts', ...extra });

test('fingerprints are stable, 16 hex characters, and ignore the working folder', () => {
    const a = fingerprint(F('CERT_RSA', 'example.com:443'));
    assert.match(a, /^[0-9a-f]{16}$/);
    assert.equal(a, fingerprint({ rule: 'CERT_RSA', target: 'example.com:443' }));
    assert.notEqual(a, fingerprint(F('CERT_RSA', 'example.org:443')));
    assert.equal(fingerprint(F('CODE_RSA_SIGNATURE', '/work/repo/src/a.js'), { cwd: '/work/repo' }), fingerprint(F('CODE_RSA_SIGNATURE', 'src/a.js'), { cwd: '/elsewhere' }));
    assert.equal(fingerprint(F('CODE_RSA_SIGNATURE', 'C:\\work\\repo\\src\\a.js'), { cwd: 'C:\\work\\repo' }), fingerprint(F('CODE_RSA_SIGNATURE', 'src/a.js'), { cwd: '/x' }));
});

test('parseIgnore: rules, targets, fingerprints, expiry, reasons and every error', () => {
    const { entries, errors } = parseIgnore('\uFEFF# header\r\nCERT_RSA\nTLS_NO_HYBRID_KEX legacy-*.example.com:443 until=2099-12-31 # vendor box\n* src/vendor/*\nfp:0123456789ABCDEF # one\n\n');
    assert.deepEqual(errors, []);
    assert.equal(entries.length, 4);
    assert.equal(entries[1].reason, 'vendor box');
    assert.equal(entries[1].until, '2099-12-31');
    assert.equal(entries[3].fingerprint, '0123456789abcdef');
    const bad = parseIgnore('NOPE\n*\nfp:12\nfp:0123456789abcdef host\nCERT_RSA a b\nCERT_RSA until=soon\nCERT_RSA until=2026-13-45\n').errors;
    assert.equal(bad.length, 7, bad.join('\n'));
    assert.match(bad[0], /line 1: unknown rule id NOPE/);
    assert.match(bad[1], /needs a narrower target pattern/);
    assert.match(bad[2], /16 hex/);
});

test('applySuppressions: matching, globs, expiry and unused entries', () => {
    const findings = [F('CERT_RSA', 'a.example.com:443'), F('CERT_RSA', 'b.example.com:443'), F('TLS_NO_HYBRID_KEX', 'legacy-1.example.com:443'), F('CODE_WEAK_HASH', 'src/vendor/md5.js')];
    const fp = fingerprint(findings[1]);
    const { entries } = parseIgnore(`CERT_RSA a.*\nfp:${fp}\nTLS_NO_HYBRID_KEX legacy-* until=2020-01-01\n* src/vendor/*\nCODE_PRIVATE_KEY`);
    const r = applySuppressions(findings.map((f) => ({ ...f, fingerprint: fingerprint(f) })), entries, { now: new Date('2026-12-03') });
    assert.deepEqual(r.suppressed.map((f) => f.target), ['a.example.com:443', 'b.example.com:443', 'src/vendor/md5.js']);
    assert.deepEqual(r.active.map((f) => f.id), ['TLS_NO_HYBRID_KEX']);
    assert.deepEqual(r.expired.map((e) => e.line), [3]);
    assert.deepEqual(r.unused.map((e) => e.line), [5]);
});

test('compareBaseline: new, unchanged, fixed; old reports without fingerprints; suppressed is not fixed', () => {
    const mk = (fs) => fs.map((f) => ({ ...f, fingerprint: fingerprint(f) }));
    const old = { generatedAt: '2026-11-01T00:00:00Z', findings: [F('CERT_RSA', 'a:443'), F('TLS_LEGACY_VERSION', 'b:443'), F('TLS_HYBRID_OK', 'c:443', 'info'), F('CERT_RSA', 'gone:443')] };
    const now = mk([F('CERT_RSA', 'a:443'), F('TLS_NO_HYBRID_KEX', 'd:443')]);
    const r = compareBaseline(now, old, { suppressed: mk([F('TLS_LEGACY_VERSION', 'b:443')]) });
    assert.deepEqual(r.findings.map((f) => f.baselineState), ['unchanged', 'new']);
    assert.deepEqual(r.summary, { generatedAt: '2026-11-01T00:00:00Z', new: 1, unchanged: 1, fixed: 1 });
    assert.throws(() => compareBaseline(now, { nope: 1 }), /JSON report/);
});

async function codeReport(options = {}) {
    const dir = mkdtempSync(join(tmpdir(), 'pqc-out-'));
    writeFileSync(join(dir, 'auth.js'), "jwt.sign(p, k, { algorithm: 'RS256' });\ncrypto.publicEncrypt(k, b);\nconst h = crypto.createHash('md5');\n");
    return { dir, report: await runChecks({ code: [dir], ...options }) };
}

test('runChecks applies an ignore file and a baseline, and rejects bad ones before scanning', async () => {
    const { report: first } = await codeReport();
    assert.ok(first.findings.every((f) => /^[0-9a-f]{16}$/.test(f.fingerprint)));
    const { report } = await codeReport({ ignore: 'CODE_WEAK_HASH * # accepted', baseline: { findings: [] } });
    assert.equal(report.suppressed.length, 1);
    assert.equal(report.suppressed[0].suppressedBy.reason, 'accepted');
    assert.ok(report.findings.every((f) => f.id !== 'CODE_WEAK_HASH' && f.baselineState === 'new'));
    assert.equal(report.summary.counts.low, 0, 'suppressed findings are not counted');
    await assert.rejects(runChecks({ code: ['.'], ignore: 'NOT_A_RULE' }), /Ignore file: line 1/);
    await assert.rejects(runChecks({ code: ['.'], ignore: 42 }), /ignore must be/);
    await assert.rejects(runChecks({ code: ['.'], baseline: { findings: 'x' } }), /baseline must be/);
});

test('SARIF: levels, security-severity, file locations, fingerprints, suppressions, no info results', async () => {
    const { report: scanned } = await codeReport({ ignore: 'CODE_WEAK_HASH *' });
    // The temp folder is outside the repository; place the findings at src/auth.js as a repo scan would.
    const inRepo = (f) => ({ ...f, file: 'src/auth.js', target: 'src/auth.js' });
    const report = { ...scanned, findings: scanned.findings.map(inRepo), suppressed: scanned.suppressed.map(inRepo) };
    const withInfo = { ...report, findings: [...report.findings, { ...F('TLS_HYBRID_OK', 'x:443', 'info'), fingerprint: 'ffffffffffffffff' }, { ...F('CERT_RSA', 'api.example.com:443', 'medium'), fingerprint: 'eeeeeeeeeeeeeeee' }] };
    // A code file outside the repository is reported at the anchor, never as "../" (GitHub rejects that).
    const outside = buildSarif({ ...scanned, suppressed: [] }).runs[0].results;
    assert.ok(outside.every((r) => r.locations[0].physicalLocation.artifactLocation.uri === '.pqcignore'));
    const s = buildSarif(withInfo);
    const run = s.runs[0];
    assert.equal(s.version, '2.1.0');
    assert.ok(!run.results.some((r) => r.ruleId === 'TLS_HYBRID_OK'), 'info findings are left out');
    const enc = run.results.find((r) => r.ruleId === 'CODE_RSA_ENCRYPTION');
    assert.equal(enc.level, 'error');
    assert.equal(enc.properties['security-severity'], '8.0');
    assert.equal(enc.locations[0].physicalLocation.region.startLine, 2);
    assert.match(enc.locations[0].physicalLocation.artifactLocation.uri, /auth\.js$/);
    assert.ok(!enc.locations[0].physicalLocation.artifactLocation.uri.includes('\\'));
    const host = run.results.find((r) => r.ruleId === 'CERT_RSA');
    assert.equal(host.locations[0].logicalLocations[0].name, 'api.example.com:443');
    assert.equal(host.locations[0].physicalLocation.artifactLocation.uri, '.pqcignore');
    assert.equal(buildSarif({ ...withInfo, inputs: { configFile: 'ci/pqc.json' } }).runs[0].results.find((r) => r.ruleId === 'CERT_RSA').locations[0].physicalLocation.artifactLocation.uri, 'ci/pqc.json');
    const supp = run.results.find((r) => r.ruleId === 'CODE_WEAK_HASH');
    assert.equal(supp.suppressions[0].kind, 'external');
    for (const r of run.results) {
        assert.equal(run.tool.driver.rules[r.ruleIndex].id, r.ruleId);
        assert.match(r.partialFingerprints['pqcFinding/v1'], /^[0-9a-f]{16}$/);
    }
    // Every location must be relative (code scanning maps it onto the repository) and never a
    // full local path such as /home/user/... or C:\Users\...
    for (const r of run.results) {
        for (const loc of [...r.locations, ...(r.relatedLocations || [])]) {
            const uri = loc.physicalLocation.artifactLocation.uri;
            assert.ok(!/^(\/|[A-Za-z]:|file:)/.test(decodeURIComponent(uri)), `relative uri expected, got ${uri}`);
        }
    }
});

test('CBOM: detection of real-world algorithm names', () => {
    const names = (s) => detectAlgorithms(s).map((a) => a.name);
    assert.deepEqual(names('RSA_SIGN_PSS_2048_SHA256'), ['RSA-2048']);
    assert.deepEqual(names('RSA_DECRYPT_OAEP_3072_SHA256').concat(detectAlgorithms('RSA_DECRYPT_OAEP_3072_SHA256').map((a) => a.primitive)), ['RSA-3072', 'pke']);
    assert.deepEqual(names('X25519MLKEM768'), ['X25519MLKEM768']);
    assert.deepEqual(names('X25519:prime256v1'), ['X25519', 'ECDSA-P256']);
    assert.deepEqual(names('PQ_SIGN_ML_DSA_65'), ['ML-DSA-65']);
    assert.deepEqual(names('ML_KEM_768'), ['ML-KEM-768']);
    assert.deepEqual(names('rsa-sha2-512'), ['RSA'], '512 is a hash size, not a key size');
    assert.deepEqual(names('ECDSAP256SHA256 RSASHA256 2048-bit'), ['ECDSA-P256', 'RSA-2048']);
    assert.deepEqual(names('hostname rsa.example.com is not checked here because only crypto fields are read'), ['RSA']);
    assert.equal(detectAlgorithms('ML-KEM-1024')[0].level, 5);
    assert.equal(detectAlgorithms('RSA 4096')[0].level, 0);
});

test('CBOM: CycloneDX 1.6 shape from a report with endpoints and keys', () => {
    const report = {
        generatedAt: '2026-12-03T00:00:00.000Z', summary: { worst: 'high' },
        inventory: [
            { asset: 'example.com:443', kind: 'tls-endpoint', reachable: true, protocol: 'TLSv1.3', cipher: 'TLS_AES_256_GCM_SHA384', hybridKeyExchange: true, certificates: [{ key: 'EC prime256v1', issuer: 'CA', validTo: 'Jan  1 00:00:00 2027 GMT' }] },
            { asset: 'rsa-host.example.com:443', kind: 'tls-endpoint', reachable: false },
            { asset: 'keyvault kv key k', kind: 'azure-key', keyType: 'RSA-HSM', bits: 3072 },
            { asset: 'ssh://github.com:22', kind: 'ssh-server', reachable: true, postQuantumKex: ['mlkem768x25519-sha256'], hostKeyAlgorithms: ['ssh-ed25519', 'rsa-sha2-512'] },
        ],
    };
    const b = buildCbom(report, { serialNumber: 'urn:uuid:00000000-0000-4000-8000-000000000000' });
    assert.equal(b.bomFormat, 'CycloneDX');
    assert.equal(b.specVersion, '1.6');
    const algos = b.components.filter((c) => c.cryptoProperties.assetType === 'algorithm').map((c) => c.name);
    assert.deepEqual(algos.sort(), ['ECDSA-P256', 'Ed25519', 'RSA', 'RSA-3072', 'X25519MLKEM768', 'mlkem768x25519-sha256'].sort());
    const tls = b.components.find((c) => c.name === 'TLS example.com:443');
    assert.equal(tls.cryptoProperties.protocolProperties.version, '1.3');
    assert.ok(tls.cryptoProperties.protocolProperties.cryptoRefArray.every((ref) => b.components.some((c) => c['bom-ref'] === ref)));
    const cert = b.components.find((c) => c.cryptoProperties.assetType === 'certificate');
    assert.equal(cert.cryptoProperties.certificateProperties.notValidAfter, '2027-01-01T00:00:00.000Z');
    assert.ok(!algos.includes('RSA') || b.components.find((c) => c.name === 'RSA').evidence.occurrences[0].location === 'ssh://github.com:22', 'host names are never read as algorithms');
    const refs = b.components.map((c) => c['bom-ref']);
    assert.equal(new Set(refs).size, refs.length, 'bom-refs are unique');
});

test('HTML: self-contained, escaped, filterable', async () => {
    const { report } = await codeReport();
    const evil = { ...report, findings: [{ ...report.findings[0], target: '<img src=x onerror=alert(1)>', evidence: '"><script>alert(2)</script>' }, ...report.findings.slice(1)] };
    const html = buildHtml(evil);
    assert.match(html, /^<!doctype html>/);
    assert.ok(!html.includes('<img src=x'));
    assert.ok(!html.includes('<script>alert'));
    assert.ok(html.includes('&lt;img src=x onerror=alert(1)&gt;'));
    assert.ok(!/(src|href)="https?:\/\/(?!www\.rfc-editor|csrc|github|www\.openssh|www\.wireguard|nvlpubs|datatracker)/.test(html), 'no external resources');
    assert.match(html, /Content-Security-Policy/);
    assert.match(html, /data-filter="critical"/);
});

test('summary and Markdown show baseline and suppressed counts', async () => {
    const { report } = await codeReport({ ignore: 'CODE_WEAK_HASH *', baseline: { findings: [] } });
    const sum = buildSummary(report);
    assert.match(sum, /\*\*\d+ new\*\*/);
    assert.match(sum, /1 finding\(s\) suppressed/);
    assert.match(sum, /\(new\)/);
    const md = buildMarkdown(report);
    assert.match(md, /## Suppressed/);
    assert.match(md, /fp:[0-9a-f]{16}/);
});

test('CLI writes every format, appends the summary, and --fail-on counts only new findings with a baseline', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'pqc-cli-'));
    writeFileSync(join(dir, 'a.js'), "crypto.publicEncrypt(k, b);\n");
    const out = join(dir, 'reports', 'pqc');
    const quiet = (fn) => async (...a) => { const w = process.stderr.write; process.stderr.write = () => true; try { return await fn(...a); } finally { process.stderr.write = w; } };
    const run = quiet(main);
    assert.equal(await run(['code', dir, '--no-ignore', '--out', out, '--html', '--sarif', '--cbom', '--summary', join(dir, 'sum.md'), '--fail-on', 'high']), 2);
    for (const ext of ['.md', '.json', '.html', '.sarif', '.cdx.json']) assert.ok(existsSync(`${out}${ext}`), ext);
    assert.match(readFileSync(join(dir, 'sum.md'), 'utf8'), /Post-quantum readiness/);
    assert.equal(await run(['code', dir, '--no-ignore', '--out', join(dir, 'r2'), '--baseline', `${out}.json`, '--fail-on', 'high']), 0, 'nothing new since the baseline');
    await assert.rejects(run(['code', dir, '--ignore-file', join(dir, 'missing')]), /Ignore file not found/);
    await assert.rejects(run(['code', dir, '--no-ignore', '--baseline', join(dir, 'a.js')]), /not a JSON report/);
    await assert.rejects(run(['code', dir, '--no-ignore', '--ignore-file', 'x']), /either --ignore-file or --no-ignore/);
});

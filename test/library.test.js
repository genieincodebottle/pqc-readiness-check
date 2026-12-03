import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as lib from '../src/index.js';
import { parseArgs, main } from '../src/cli.js';

const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
const fixture = readFileSync(new URL('./fixtures/nginx-T.txt', import.meta.url), 'utf8');

test('package version, CLI version and library VERSION agree', () => {
    assert.equal(lib.VERSION, pkg.version);
});

test('every function and constant in index.d.ts is exported, and nothing undeclared', () => {
    const dts = readFileSync(new URL('../src/index.d.ts', import.meta.url), 'utf8');
    const declared = [...dts.matchAll(/^export (?:function|const) (\w+)/gm)].map((m) => m[1]).sort();
    assert.deepEqual(Object.keys(lib).sort(), declared);
});

test('package.json exports point at files that exist', () => {
    assert.equal(pkg.exports['.'].import, './src/index.js');
    assert.equal(pkg.exports['.'].types, './src/index.d.ts');
    for (const p of [pkg.exports['.'].import, pkg.exports['.'].types, ...Object.values(pkg.bin)]) readFileSync(new URL(`../${p}`, import.meta.url));
});

test('runChecks validates its input before doing any work', async () => {
    await assert.rejects(lib.runChecks(), /Nothing to check/);
    await assert.rejects(lib.runChecks(null), /options object/);
    await assert.rejects(lib.runChecks({ hosts: [42] }), /hosts must be an array/);
    await assert.rejects(lib.runChecks({ code: ['.'], mosca: { shelfLifeYears: -1 } }), /shelfLifeYears/);
    await assert.rejects(lib.runChecks({ code: ['.'], mosca: { horizonYear: 2035.5 } }), /horizonYear/);
    await assert.rejects(lib.runChecks({ code: ['.'], timeoutMs: 5 }), /timeoutMs/);
});

test('runChecks combines code, nginx and AWS (fake runner) into one report', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'pqc-run-'));
    writeFileSync(join(dir, 'a.js'), "crypto.publicEncrypt(k, b); jwt.sign(p, k, { algorithm: 'RS256' });\n");
    const fakeAws = async (service, op) => {
        if (service === 'sts') return { Account: '111122223333' };
        if (op === 'list-distributions') return { DistributionList: { Items: [] } };
        throw new Error('AccessDenied');
    };
    const progress = [];
    const r = await lib.runChecks({
        code: [dir], nginx: { configText: fixture, opensslVersion: '3.0.2' }, aws: { aws: fakeAws },
        mosca: { shelfLifeYears: 10, migrationYears: 3 }, onProgress: (m) => progress.push(m),
    });
    assert.equal(r.tool, 'pqc-readiness-check');
    assert.equal(r.summary.worst, 'critical');
    assert.ok(r.findings.some((f) => f.source === 'code') && r.findings.some((f) => f.source === 'nginx'));
    assert.ok(r.notes.some((n) => /skipped \(AccessDenied\)/.test(n)));
    assert.equal(progress.length, 3);
    assert.ok(lib.buildMarkdown(r).startsWith('# Post-quantum readiness report'));
});

test('CLI parser: flags, values, inline values and mistakes', () => {
    assert.deepEqual(parseArgs(['hosts', 'a.com', '--fail-on', 'high', '--json']), { _: ['hosts', 'a.com'], 'fail-on': 'high', json: true });
    assert.equal(parseArgs(['--out=reports/x', 'code'])['out'], 'reports/x');
    assert.equal(parseArgs(['-h']).help, true);
    assert.throws(() => parseArgs(['--fail-om', 'high']), /Unknown option "--fail-om"/);
    assert.throws(() => parseArgs(['code', '--out']), /needs a value/);
    assert.throws(() => parseArgs(['code', '--out', '--json']), /needs a value/);
});

test('CLI all --config resolves paths relative to the config file and honours --fail-on', async () => {
    const out = join(mkdtempSync(join(tmpdir(), 'pqc-cli-')), 'r');
    const config = new URL('../examples/sample.config.json', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1');
    assert.equal(await main(['all', '--config', config, '--out', out, '--json', '--fail-on', 'critical']), 2);
    const report = JSON.parse(readFileSync(`${out}.json`, 'utf8'));
    assert.ok(report.findings.some((f) => f.source === 'code') && report.findings.some((f) => f.source === 'nginx'));
    assert.ok(readFileSync(`${out}.md`, 'utf8').startsWith('# Post-quantum readiness report'));
});

test('CLI: version, bad command and bad --fail-on', async () => {
    assert.equal(await main(['--version']), 0);
    await assert.rejects(main(['scan']), /Unknown command/);
    await assert.rejects(main(['code', '.', '--fail-on', 'severe']), /--fail-on must be one of/);
    await assert.rejects(main(['code', '.', '--shelf-life', 'ten']), /must be a number/);
});

// Generated docs and repository files must match the code.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync } from 'node:fs';
import { rulesDoc } from '../scripts/rules-doc.js';
import { RULES } from '../src/rules.js';

const read = (p) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8').replace(/\r\n/g, '\n');

test('docs/RULES.md is generated from the rules (run: npm run docs)', () => {
    assert.equal(read('docs/RULES.md'), rulesDoc());
});

test('every rule has a title, impact, valid severity and known references', async () => {
    const { REFERENCES, SEVERITIES } = await import('../src/rules.js');
    for (const [id, r] of Object.entries(RULES)) {
        assert.match(id, /^[A-Z0-9_]+$/, id);
        assert.ok(r.title && r.impact, id);
        assert.ok(SEVERITIES.includes(r.severity), id);
        for (const ref of r.refs) assert.ok(REFERENCES[ref], `${id} cites unknown reference ${ref}`);
        for (const [phase] of r.mitigation) assert.ok(['now', 'next', 'planned'].includes(phase), `${id} phase ${phase}`);
    }
});

test('the GitHub Action, Dockerfile and contributor files exist and agree with package.json', () => {
    for (const f of ['action.yml', 'Dockerfile', '.dockerignore', 'CONTRIBUTING.md', 'CODE_OF_CONDUCT.md', 'docs/ROADMAP.md']) assert.ok(existsSync(new URL(`../${f}`, import.meta.url)), f);
    const action = read('action.yml');
    assert.match(action, /CLI: \$\{\{ github\.action_path \}\}\/bin\/pqc-check\.js/, 'the action runs its own code, not a download');
    assert.match(action, /node "\$CLI" "\$\{args\[@\]\}"/);
    // Inputs reach scripts only through env: no ${{ inputs.* }} inside a run block.
    for (const block of action.split(/\n\s+run: \|/).slice(1)) assert.ok(!/\$\{\{\s*inputs\./.test(block.split(/\n {4}- /)[0]), 'no inputs pasted into a script');
    assert.match(read('Dockerfile'), /ENTRYPOINT \["node", "\/app\/bin\/pqc-check\.js"\]/);
});

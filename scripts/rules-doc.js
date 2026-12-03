// Generates docs/RULES.md from src/rules.js, so the page can never drift from the code.
//   node scripts/rules-doc.js          write docs/RULES.md
//   node scripts/rules-doc.js --check  exit 1 if docs/RULES.md is out of date (used by the tests)
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { RULES, REFERENCES } from '../src/rules.js';

const SOURCES = [
    ['TLS endpoints', /^(TLS_|CERT_)/], ['SSH', /^SSH_/], ['Token signing (JWKS)', /^JWKS_/], ['DNSSEC', /^DNSSEC_/],
    ['Source code', /^CODE_/], ['Dependencies and containers', /^(DEP_|DOCKER_)/], ['nginx', /^NGINX_/],
    ['Apache, HAProxy, Envoy', /^WEB_/], ['VPN', /^VPN_/], ['AWS', /^AWS_/], ['Kubernetes', /^K8S_/], ['Azure', /^AZURE_/], ['GCP', /^GCP_/], ['Databases', /^SQL_/],
];
const BREAKS = { quantum: 'quantum computer', factoring: 'factoring break', dlog: 'discrete-log break', classical: 'already weak today' };
const PHASE = { now: 'Now', next: 'Next', planned: 'Planned' };

export function rulesDoc() {
    const L = ['# Rules', '', 'Every finding comes from one of these rules. The data lives in [src/rules.js](../src/rules.js) and [src/rules-extra.js](../src/rules-extra.js); this page is generated from it with `node scripts/rules-doc.js`.', ''];
    L.push('- **Severity** is the starting level. Findings that expose recorded data can be raised one level by Mosca\'s rule.');
    L.push('- **Recorded data exposed** means traffic or data copied today could be read after a break (harvest now, decrypt later).');
    L.push('- Suppress a rule in `.pqcignore` by its id, for example `CERT_RSA legacy.example.com:443 until=2027-06-30 # reason`.', '');
    const ids = Object.keys(RULES);
    const grouped = SOURCES.map(([name, re]) => [name, ids.filter((id) => re.test(id))]);
    const rest = ids.filter((id) => !SOURCES.some(([, re]) => re.test(id)));
    if (rest.length) grouped.push(['Other', rest]);
    L.push('| Area | Rules |', '|---|---|');
    for (const [name, list] of grouped) if (list.length) L.push(`| ${name} | ${list.map((id) => `[${id}](#${id.toLowerCase()})`).join(', ')} |`);
    L.push('');
    for (const [name, list] of grouped) {
        if (!list.length) continue;
        L.push(`## ${name}`, '');
        for (const id of list) {
            const r = RULES[id];
            L.push(`### ${id}`, '', `**${r.title}**`, '');
            L.push(`Severity **${r.severity}**, effort ${r.effort}, category ${r.category}. Broken by: ${r.breaks.map((b) => BREAKS[b]).join(', ') || 'nothing known'}. Recorded data exposed: ${r.harvest ? 'yes' : 'no'}.`, '');
            L.push(r.impact, '');
            if (r.mitigation.length) { for (const [p, s] of r.mitigation) L.push(`- **${PHASE[p] || p}**: ${s}`); L.push(''); }
            const refs = r.refs.filter((k) => REFERENCES[k]);
            if (refs.length) L.push(`References: ${refs.map((k) => `[${REFERENCES[k][0]}](${REFERENCES[k][1]})`).join('; ')}`, '');
        }
    }
    return `${L.join('\n').trimEnd()}\n`;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1])) {
    const path = new URL('../docs/RULES.md', import.meta.url);
    const want = rulesDoc();
    if (process.argv.includes('--check')) {
        let have = '';
        try { have = readFileSync(path, 'utf8').replace(/\r\n/g, '\n'); } catch { /* missing */ }
        if (have !== want) { console.error('docs/RULES.md is out of date. Run: node scripts/rules-doc.js'); process.exit(1); }
    } else writeFileSync(path, want);
}

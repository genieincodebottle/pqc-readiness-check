// Report writer: Markdown for people, JSON for CI and other tools.
import { REFERENCES } from './rules.js';
import { SCENARIOS } from './risk.js';

export const VERSION = '0.2.4';

const SEV_LABEL = { critical: 'CRITICAL', high: 'HIGH', medium: 'MEDIUM', low: 'LOW', info: 'INFO' };
const PHASE_LABEL = { now: 'Now', next: 'Next', planned: 'Planned' };
const BREAKS_LABEL = { quantum: 'quantum computer', factoring: 'factoring break', dlog: 'discrete-log break', classical: 'already weak today' };

// Untrusted text (code snippets, server names, cloud resource names) is escaped so it cannot inject
// HTML into a rendered report or break a Markdown table.
// Markdown syntax in scanned text (a certificate issuer such as "![x](https://evil/p.png)") is
// backslash-escaped so it shows as text, never as a link, image or formatting. Long values are cut.
const clip = (s) => { const v = String(s ?? ''); return v.length > 600 ? `${v.slice(0, 600)}...` : v; };
const txt = (s) => clip(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/\r?\n/g, ' ')
    .replace(/[\\`*_[\]~|]/g, '\\$&');
// Table cells: escape backslashes first, then pipes, so "a\|b" cannot close a cell early.
const esc = txt; // txt already escapes backslashes and pipes, so it is safe in table cells
const code = (s) => '`' + String(s ?? '').replace(/`/g, "'").replace(/\r?\n/g, ' ') + '`';

export function buildJson({ inputs, mosca, summary, scenarios, plan, findings, suppressed = [], baseline = null, inventory, notes, runtime }) {
    return {
        tool: 'pqc-readiness-check', version: VERSION, generatedAt: new Date().toISOString(), runtime, inputs,
        mosca, summary, baseline, scenarios, plan,
        findings: findings.map(({ mitigation, refs, ...f }) => ({ ...f, mitigation, refs })),
        suppressed: suppressed.map(({ id, title, severity, source, target, file, locations, fingerprint, suppressedBy }) => ({ id, title, severity, source, target, file, locations, fingerprint, suppressedBy })),
        inventory, notes,
    };
}

/** Short Markdown for a CI job summary or a pull-request comment. */
export function buildSummary(r, { maxItems = 10 } = {}) {
    const c = r.summary.counts;
    const L = [`### Post-quantum readiness: ${SEV_LABEL[r.summary.worst]}`, ''];
    L.push('| Critical | High | Medium | Low | Info |', '|---|---|---|---|---|', `| ${c.critical} | ${c.high} | ${c.medium} | ${c.low} | ${c.info} |`, '');
    if (r.baseline) L.push(`Compared with the baseline: **${r.baseline.new} new**, ${r.baseline.unchanged} unchanged, ${r.baseline.fixed} fixed.`, '');
    if (r.suppressed?.length) L.push(`${r.suppressed.length} finding(s) suppressed by the ignore file.`, '');
    const items = r.findings.filter((f) => f.severity !== 'info');
    if (items.length) {
        L.push('| Severity | Finding | Target |', '|---|---|---|');
        for (const f of items.slice(0, maxItems)) L.push(`| ${SEV_LABEL[f.severity]}${f.baselineState === 'new' ? ' (new)' : ''} | ${esc(f.title)} | ${esc(f.target)} |`);
        if (items.length > maxItems) L.push('', `...and ${items.length - maxItems} more in the full report.`);
        L.push('');
    } else L.push('No findings to act on.', '');
    L.push(`<sub>pqc-readiness-check ${r.version}</sub>`);
    return L.join('\n');
}

export function buildMarkdown(r) {
    const L = [];
    const real = r.findings.filter((f) => f.severity !== 'info');
    const good = r.findings.filter((f) => f.severity === 'info');

    L.push('# Post-quantum readiness report', '');
    L.push(`Generated ${r.generatedAt} by pqc-readiness-check ${r.version} (Node ${r.runtime.node}, OpenSSL ${r.runtime.openssl}).`);
    const scanned = [];
    const i = r.inputs;
    if (i.hosts?.length) scanned.push(`${i.hosts.length} TLS host(s)`);
    if (i.ssh?.length) scanned.push(`${i.ssh.length} SSH server(s)`);
    if (i.jwks?.length) scanned.push(`${i.jwks.length} JWKS endpoint(s)`);
    if (i.dnssec?.length) scanned.push(`DNSSEC for ${i.dnssec.length} domain(s)`);
    if (i.code?.length) scanned.push(`code in ${i.code.map(txt).join(', ')}`);
    for (const k of ['nginx', 'apache', 'haproxy', 'envoy']) if (i[k]) scanned.push(`${k} config`);
    if (i.vpn?.length) scanned.push(`VPN config in ${i.vpn.map(txt).join(', ')}`);
    if (i.aws) scanned.push(`AWS (${txt((i.aws.regions || [i.aws.region]).join(', '))}${i.aws.profile ? `, profile ${txt(i.aws.profile)}` : ''})`);
    if (i.k8s) scanned.push(`Kubernetes${i.k8s.context ? ` (context ${txt(i.k8s.context)})` : ''}`);
    if (i.azure) scanned.push('Azure');
    if (i.gcp) scanned.push(`GCP${i.gcp.project ? ` (project ${txt(i.gcp.project)})` : ''}`);
    L.push(`Scanned: ${scanned.join('; ') || 'nothing'}.`, '');

    L.push('## Summary', '');
    L.push(`Highest severity: **${SEV_LABEL[r.summary.worst]}**. ${real.length} finding(s) to act on, ${good.length} already in good shape.`, '');
    L.push('| Critical | High | Medium | Low | Info |', '|---|---|---|---|---|');
    L.push(`| ${r.summary.counts.critical} | ${r.summary.counts.high} | ${r.summary.counts.medium} | ${r.summary.counts.low} | ${r.summary.counts.info} |`, '');
    if (r.baseline) L.push(`Compared with the baseline from ${txt(r.baseline.generatedAt || 'an earlier run')}: **${r.baseline.new} new**, ${r.baseline.unchanged} unchanged, ${r.baseline.fixed} fixed. New findings are marked (new).`, '');
    if (r.suppressed?.length) L.push(`${r.suppressed.length} finding(s) suppressed by the ignore file are listed under Suppressed.`, '');

    L.push('## What breaks under each scenario', '');
    L.push('Recorded data exposed means traffic or data copied today could be read later (harvest now, decrypt later). Forgery or impersonation needs the break at the moment of attack.', '');
    L.push('| Scenario | Findings affected | Recorded data exposed | Forgery or impersonation |', '|---|---|---|---|');
    for (const key of Object.keys(SCENARIOS)) {
        const s = r.scenarios[key];
        L.push(`| ${esc(s.description)} | ${s.exposures} | ${s.recordedDataExposed} | ${s.forgeryOrImpersonation} |`);
    }
    L.push('');

    const m = r.mosca;
    L.push("## Mosca's rule (planning inputs)", '');
    L.push(`Data must stay secret for **${m.shelfLifeYears}** years (x) and migration takes **${m.migrationYears}** years (y), so x + y = ${m.total}. The planning horizon is **${m.horizonYear}**, ${m.yearsToHorizon} years away (NIST IR 8547 disallows quantum-vulnerable algorithms after 2035). ${m.atRisk ? 'x + y is longer, so findings that expose recorded data were raised one severity level.' : 'x + y fits inside the horizon, so severities were not raised.'} Change these with --shelf-life, --migration and --horizon.`, '');

    L.push('## Mitigation plan', '');
    if (!r.plan.length) L.push('Nothing to do.', '');
    r.plan.forEach((p, i) => {
        L.push(`### ${i + 1}. [${SEV_LABEL[p.severity]}] ${p.title}`, '');
        L.push(`Effort: ${p.effort}. Affects ${p.targets.length} target(s): ${p.targets.slice(0, 6).map(code).join(', ')}${p.targets.length > 6 ? `, and ${p.targets.length - 6} more` : ''}.`, '');
        for (const [phase, step] of p.steps) L.push(`- **${PHASE_LABEL[phase] || phase}**: ${step}`);
        L.push('');
    });

    L.push('## Findings', '');
    for (const f of real) {
        L.push(`### [${SEV_LABEL[f.severity]}] ${f.title}${f.baselineState === 'new' ? ' (new)' : ''}`, '');
        L.push(`- **Target**: ${code(f.target)}`);
        L.push(`- **Evidence**: ${txt(f.evidence)}`);
        L.push(`- **Why it matters**: ${f.impact}`);
        L.push(`- **Broken by**: ${f.breaks.map((b) => BREAKS_LABEL[b]).join(', ') || 'nothing known'}`);
        for (const n of f.notes) L.push(`- **Note**: ${n}`);
        if (f.fingerprint) L.push(`- **Fingerprint**: ${code(f.fingerprint)} (to suppress it, add \`fp:${f.fingerprint}\` to .pqcignore)`);
        L.push('');
    }
    if (good.length) {
        L.push('### Already in good shape', '');
        for (const f of good) L.push(`- ${f.title}: ${code(f.target)}. ${txt(f.evidence)}`);
        L.push('');
    }

    if (r.suppressed?.length) {
        L.push('## Suppressed', '');
        L.push('| Severity | Finding | Target | Reason | Until |', '|---|---|---|---|---|');
        for (const f of r.suppressed) L.push(`| ${SEV_LABEL[f.severity]} | ${esc(f.title)} | ${esc(f.target)} | ${esc(f.suppressedBy?.reason || '-')} | ${esc(f.suppressedBy?.until || '-')} |`);
        L.push('');
    }

    L.push('## Inventory', '');
    const kinds = [...new Set(r.inventory.map((i) => i.kind))];
    for (const kind of kinds) {
        const rows = r.inventory.filter((i) => i.kind === kind);
        const cols = [...new Set(rows.flatMap((x) => Object.keys(x)))].filter((c) => c !== 'kind');
        L.push(`### ${kind}`, '');
        L.push(`| ${cols.join(' | ')} |`, `|${cols.map(() => '---').join('|')}|`);
        for (const row of rows) L.push(`| ${cols.map((c) => esc(typeof row[c] === 'object' && row[c] !== null ? JSON.stringify(row[c]) : row[c])).join(' | ')} |`);
        L.push('');
    }

    L.push('## Notes and limits', '');
    for (const n of r.notes) L.push(`- ${txt(n)}`);
    L.push('- This tool sees only what you point it at. Connections between your own services, a CDN and its origin, and third-party APIs need their own checks (see docs/ORIGIN_PROBE.md).');
    L.push('- Code findings are pattern matches: review each line to see whether the key protects long-lived data, short-lived tokens or nothing sensitive.');
    L.push('');

    const used = [...new Set(r.findings.flatMap((f) => f.refs))].filter((k) => REFERENCES[k]);
    if (used.length) {
        L.push('## References', '');
        for (const k of used) L.push(`- [${REFERENCES[k][0]}](${REFERENCES[k][1]})`);
        L.push('');
    }
    return L.join('\n');
}

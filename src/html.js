// Single-file HTML report: no external requests, works offline, light and dark themes,
// severity filter and search. Every value from a scan is escaped before it is written.
import { REFERENCES } from './rules.js';
import { SCENARIOS } from './risk.js';

const SEV = ['critical', 'high', 'medium', 'low', 'info'];
const LABEL = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };
const PHASE = { now: 'Now', next: 'Next', planned: 'Planned' };
const BREAKS = { quantum: 'quantum computer', factoring: 'factoring break', dlog: 'discrete-log break', classical: 'already weak today' };

const h = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
const safeUrl = (u) => (/^https:\/\//i.test(String(u)) ? h(u) : '#');
const cell = (v) => h(v !== null && typeof v === 'object' ? JSON.stringify(v) : v);

const CSS = `
:root{--bg:#ffffff;--fg:#1d2433;--muted:#5b6475;--line:#dfe3ea;--card:#f6f8fb;--accent:#1f5fbf;
--critical:#b42318;--high:#c4320a;--medium:#9a5b00;--low:#1f5fbf;--info:#067647;color-scheme:light}
@media (prefers-color-scheme:dark){:root{--bg:#0f141b;--fg:#e6e9ef;--muted:#a3abb9;--line:#2a3340;--card:#161d27;--accent:#7fb0ff;
--critical:#ff8a80;--high:#ffab70;--medium:#f5c84c;--low:#8ab4ff;--info:#6fdc9c;color-scheme:dark}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:1080px;margin:0 auto;padding:clamp(16px,4vw,40px)}h1{font-size:clamp(22px,3vw,30px);margin:0 0 4px}
h2{font-size:20px;margin:36px 0 12px;padding-bottom:6px;border-bottom:1px solid var(--line)}h3{font-size:16px;margin:0}
.meta{color:var(--muted);font-size:13px}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:10px;margin:16px 0}
.card{border:1px solid var(--line);border-radius:10px;padding:12px 14px;background:var(--card)}.card b{display:block;font-size:26px;line-height:1.1}
.card span{font-size:13px;color:var(--muted)}.sev{font-weight:600;font-size:12px;letter-spacing:.02em;text-transform:uppercase;border:1px solid currentColor;border-radius:6px;padding:1px 7px;white-space:nowrap}
.critical{color:var(--critical)}.high{color:var(--high)}.medium{color:var(--medium)}.low{color:var(--low)}.info{color:var(--info)}
table{width:100%;border-collapse:collapse;font-size:14px;margin:8px 0}th,td{text-align:left;padding:7px 9px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-weight:600}.wrap{overflow-x:auto}code{font:13px/1.4 ui-monospace,SFMono-Regular,Consolas,monospace;background:var(--card);border:1px solid var(--line);border-radius:5px;padding:1px 5px;word-break:break-all}
details{border:1px solid var(--line);border-radius:10px;margin:10px 0;background:var(--bg)}summary{cursor:pointer;padding:12px 14px;display:flex;gap:10px;align-items:center;list-style:none}
summary::-webkit-details-marker{display:none}summary:focus-visible,button:focus-visible,input:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
details>div{padding:0 14px 12px}ul{margin:6px 0;padding-left:20px}.phase{font-weight:600}
.controls{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:10px 0 4px}.controls button{font:inherit;font-size:13px;min-height:36px;padding:4px 12px;border-radius:8px;border:1px solid var(--line);background:var(--bg);color:var(--fg);cursor:pointer}
.controls button[aria-pressed=true]{border-color:currentColor;font-weight:600}.controls input{font:inherit;min-height:36px;padding:4px 10px;border-radius:8px;border:1px solid var(--line);background:var(--bg);color:var(--fg);flex:1;min-width:180px}
.new{font-size:12px;font-weight:600;color:var(--accent)}.empty{color:var(--muted)}footer{margin-top:40px;color:var(--muted);font-size:13px}
@media print{.controls{display:none}details{break-inside:avoid}details:not([open])>div{display:block}}
`;

const SCRIPT = `
(()=>{const on=new Set(['critical','high','medium','low','info']);const q=document.getElementById('q');
const items=[...document.querySelectorAll('[data-sev]')];const count=document.getElementById('shown');
function apply(){const t=q.value.trim().toLowerCase();let n=0;for(const el of items){const ok=on.has(el.dataset.sev)&&(!t||el.textContent.toLowerCase().includes(t));el.hidden=!ok;if(ok)n++}count.textContent=n+' shown'}
document.querySelectorAll('[data-filter]').forEach(b=>b.addEventListener('click',()=>{const s=b.dataset.filter;on.has(s)?on.delete(s):on.add(s);b.setAttribute('aria-pressed',on.has(s));apply()}));
q.addEventListener('input',apply);apply()})();
`;

/** Build a self-contained HTML report. */
export function buildHtml(r) {
    const c = r.summary.counts;
    const findings = r.findings;
    const out = [];
    out.push('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">');
    out.push(`<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">`);
    out.push(`<title>Post-quantum readiness report</title><style>${CSS}</style></head><body><main>`);
    out.push(`<h1>Post-quantum readiness report</h1><p class="meta">Generated ${h(r.generatedAt)} by pqc-readiness-check ${h(r.version)} (Node ${h(r.runtime?.node)}, OpenSSL ${h(r.runtime?.openssl)}).</p>`);

    out.push(`<div class="cards" role="list">`);
    out.push(`<div class="card" role="listitem"><span>Highest severity</span><b class="${h(r.summary.worst)}">${LABEL[r.summary.worst] || h(r.summary.worst)}</b></div>`);
    for (const s of SEV) out.push(`<div class="card" role="listitem"><span>${LABEL[s]}</span><b class="${s}">${Number(c[s]) || 0}</b></div>`);
    out.push('</div>');
    if (r.baseline) out.push(`<p>Compared with the baseline from ${h(r.baseline.generatedAt || 'an earlier run')}: <b>${Number(r.baseline.new)} new</b>, ${Number(r.baseline.unchanged)} unchanged, ${Number(r.baseline.fixed)} fixed.</p>`);
    if (r.suppressed?.length) out.push(`<p>${r.suppressed.length} finding(s) are suppressed by the ignore file (listed below).</p>`);

    out.push('<h2>Mitigation plan</h2>');
    if (!r.plan.length) out.push('<p class="empty">Nothing to do.</p>');
    r.plan.forEach((p, i) => {
        out.push(`<details${i < 3 ? ' open' : ''}><summary><span class="sev ${h(p.severity)}">${LABEL[p.severity]}</span><h3>${i + 1}. ${h(p.title)}</h3></summary><div>`);
        out.push(`<p class="meta">Effort: ${h(p.effort)}. Affects ${p.targets.length} target(s).</p><ul>`);
        for (const [phase, step] of p.steps) out.push(`<li><span class="phase">${h(PHASE[phase] || phase)}:</span> ${h(step)}</li>`);
        out.push(`</ul><p class="meta">Targets: ${p.targets.slice(0, 20).map((t) => `<code>${h(t)}</code>`).join(' ')}${p.targets.length > 20 ? ` and ${p.targets.length - 20} more` : ''}</p></div></details>`);
    });

    out.push('<h2>Findings</h2>');
    out.push('<div class="controls" aria-label="Filter findings">');
    for (const s of SEV) out.push(`<button type="button" class="${s}" data-filter="${s}" aria-pressed="true">${LABEL[s]} (${Number(c[s]) || 0})</button>`);
    out.push('<input id="q" type="search" placeholder="Search targets and evidence" aria-label="Search findings"><span id="shown" class="meta" aria-live="polite"></span></div>');
    if (!findings.length) out.push('<p class="empty">No findings.</p>');
    for (const f of findings) {
        out.push(`<details data-sev="${h(f.severity)}"><summary><span class="sev ${h(f.severity)}">${LABEL[f.severity] || h(f.severity)}</span><h3>${h(f.title)}</h3>${f.baselineState === 'new' ? '<span class="new">new</span>' : ''}</summary><div>`);
        out.push(`<p><b>Target:</b> <code>${h(f.target)}</code></p><p><b>Evidence:</b> ${h(f.evidence)}</p><p><b>Why it matters:</b> ${h(f.impact)}</p>`);
        out.push(`<p><b>Broken by:</b> ${h((f.breaks || []).map((b) => BREAKS[b] || b).join(', ') || 'nothing known')}</p>`);
        for (const n of f.notes || []) out.push(`<p class="meta">${h(n)}</p>`);
        if (f.fingerprint) out.push(`<p class="meta">Fingerprint <code>${h(f.fingerprint)}</code>. To accept it, add <code>fp:${h(f.fingerprint)}</code> to .pqcignore.</p>`);
        out.push('</div></details>');
    }

    out.push('<h2>What breaks under each scenario</h2><div class="wrap"><table><thead><tr><th>Scenario</th><th>Findings</th><th>Recorded data exposed</th><th>Forgery or impersonation</th></tr></thead><tbody>');
    for (const k of Object.keys(SCENARIOS)) { const s = r.scenarios[k]; out.push(`<tr><td>${h(s.description)}</td><td>${Number(s.exposures)}</td><td>${Number(s.recordedDataExposed)}</td><td>${Number(s.forgeryOrImpersonation)}</td></tr>`); }
    out.push('</tbody></table></div>');
    const m = r.mosca;
    out.push(`<p class="meta">Mosca's rule: data must stay secret for ${Number(m.shelfLifeYears)} years and migration takes ${Number(m.migrationYears)} years (${Number(m.total)} in total); the horizon ${Number(m.horizonYear)} is ${Number(m.yearsToHorizon)} years away. ${m.atRisk ? 'Findings that expose recorded data were raised one level.' : 'Severities were not raised.'}</p>`);

    if (r.suppressed?.length) {
        out.push('<h2>Suppressed</h2><div class="wrap"><table><thead><tr><th>Severity</th><th>Finding</th><th>Target</th><th>Reason</th><th>Until</th></tr></thead><tbody>');
        for (const f of r.suppressed) out.push(`<tr><td><span class="sev ${h(f.severity)}">${LABEL[f.severity] || h(f.severity)}</span></td><td>${h(f.title)}</td><td><code>${h(f.target)}</code></td><td>${h(f.suppressedBy?.reason || '-')}</td><td>${h(f.suppressedBy?.until || '-')}</td></tr>`);
        out.push('</tbody></table></div>');
    }

    out.push('<h2>Inventory</h2>');
    for (const kind of [...new Set((r.inventory || []).map((i) => i.kind))]) {
        const rows = r.inventory.filter((i) => i.kind === kind);
        const cols = [...new Set(rows.flatMap((x) => Object.keys(x)))].filter((k) => k !== 'kind');
        out.push(`<details><summary><h3>${h(kind)}</h3><span class="meta">${rows.length}</span></summary><div class="wrap"><table><thead><tr>${cols.map((k) => `<th>${h(k)}</th>`).join('')}</tr></thead><tbody>`);
        for (const row of rows) out.push(`<tr>${cols.map((k) => `<td>${cell(row[k])}</td>`).join('')}</tr>`);
        out.push('</tbody></table></div></details>');
    }

    out.push('<h2>Notes and limits</h2><ul>');
    for (const n of r.notes || []) out.push(`<li>${h(n)}</li>`);
    out.push('<li>This tool sees only what you point it at. Code findings are pattern matches: review each one.</li></ul>');
    const used = [...new Set(findings.flatMap((f) => f.refs || []))].filter((k) => REFERENCES[k]);
    if (used.length) { out.push('<h2>References</h2><ul>'); for (const k of used) out.push(`<li><a href="${safeUrl(REFERENCES[k][1])}" rel="noreferrer">${h(REFERENCES[k][0])}</a></li>`); out.push('</ul>'); }
    out.push(`<footer>pqc-readiness-check ${h(r.version)}. Keep this report private: it describes your infrastructure.</footer></main><script>${SCRIPT}</script></body></html>`);
    return out.join('\n');
}

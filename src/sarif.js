// SARIF 2.1.0 output for code-scanning services (GitHub, GitLab, Azure DevOps).
// Code findings point at the file and lines. Findings about servers and cloud resources have
// no file, so they point at an anchor file (the config file when one was used) and name the
// resource as a logical location. Info findings (good news) are left out; suppressed findings
// are included with a suppression so the service shows them as dismissed.
import { RULES } from './rules.js';
import { VERSION } from './report.js';

const REPO = 'https://github.com/genieincodebottle/pqc-readiness-check';
const LEVEL = { critical: 'error', high: 'error', medium: 'warning', low: 'note', info: 'none' };
// GitHub reads properties["security-severity"] (0-10) to show Critical/High/Medium/Low.
const SECURITY_SEVERITY = { critical: '9.5', high: '8.0', medium: '5.5', low: '3.0', info: '0.0' };

const toUri = (p, cwd) => {
    let s = String(p).replace(/\\/g, '/');
    const base = cwd.replace(/\\/g, '/').replace(/\/$/, '');
    if (s.toLowerCase().startsWith(`${base.toLowerCase()}/`)) s = s.slice(base.length + 1);
    return s.replace(/^\.\//, '').split('/').map(encodeURIComponent).join('/');
};

function ruleEntry(id) {
    const r = RULES[id];
    const steps = r.mitigation.map(([phase, step]) => `- ${phase}: ${step}`).join('\n');
    return {
        id,
        name: id.toLowerCase().replace(/_(\w)/g, (_, c) => c.toUpperCase()).replace(/^\w/, (c) => c.toUpperCase()),
        shortDescription: { text: r.title },
        fullDescription: { text: r.impact },
        help: { text: `${r.impact}\n\nWhat to do:\n${steps || '- Nothing; this is good news.'}`, markdown: `${r.impact}\n\n**What to do**\n\n${steps || '- Nothing; this is good news.'}` },
        helpUri: `${REPO}/blob/main/docs/RULES.md#${id.toLowerCase()}`,
        defaultConfiguration: { level: LEVEL[r.severity] },
        properties: {
            tags: ['security', 'cryptography', 'post-quantum', r.category, ...(r.harvest ? ['harvest-now-decrypt-later'] : [])],
            'security-severity': SECURITY_SEVERITY[r.severity],
            precision: 'high',
        },
    };
}

/**
 * Build a SARIF log from a report. Options: { cwd, anchor } where anchor is the file that
 * non-code findings point at (default: the config file name, or ".pqcignore").
 */
export function buildSarif(report, { cwd = process.cwd(), anchor } = {}) {
    const anchorUri = toUri(anchor || report.inputs?.configFile || '.pqcignore', cwd);
    const all = [
        ...report.findings.filter((f) => f.severity !== 'info').map((f) => ({ f, suppressed: false })),
        ...(report.suppressed || []).map((f) => ({ f: { ...RULES[f.id], ...f, evidence: '' }, suppressed: true })),
    ];
    const ruleIds = [...new Set(all.map(({ f }) => f.id))].sort();
    const index = new Map(ruleIds.map((id, i) => [id, i]));
    const results = all.map(({ f, suppressed }) => {
        // Code scanning only accepts paths inside the repository: a file outside the working folder
        // ("../x.js", "/abs/x.js", "D:/x.js") is reported like a resource, at the anchor file.
        const rel = String(f.file || f.target || '').replace(/\\/g, '/');
        const insideRepo = rel && !rel.startsWith('../') && !rel.startsWith('/') && !/^[A-Za-z]:/.test(rel);
        const isFile = (f.source === 'code' || (!f.source && Array.isArray(f.locations))) && insideRepo;
        const lines = isFile && Array.isArray(f.locations) && f.locations.length ? f.locations : [1];
        const physical = (line) => ({ physicalLocation: { artifactLocation: { uri: isFile ? toUri(f.file || f.target, cwd) : anchorUri,...(isFile ? { uriBaseId: '%SRCROOT%' } : {}) }, region: { startLine: line } } });
        const res = {
            ruleId: f.id,
            ruleIndex: index.get(f.id),
            level: LEVEL[f.severity] || 'warning',
            message: { text: `${f.title}. ${isFile ? '' : `Target: ${f.target}. `}${f.evidence || ''}`.trim() },
            locations: [{ ...physical(lines[0]), ...(isFile ? {} : { logicalLocations: [{ name: String(f.target), kind: 'resource' }] }) }],
            partialFingerprints: { 'pqcFinding/v1': f.fingerprint },
            properties: { severity: f.severity, 'security-severity': SECURITY_SEVERITY[f.severity], target: String(f.target), breaks: f.breaks || [] },
        };
        if (isFile && lines.length > 1) res.relatedLocations = lines.slice(1, 50).map((l, i) => ({ id: i + 1, ...physical(l), message: { text: `Also at line ${l}` } }));
        if (f.baselineState) res.baselineState = f.baselineState;
        if (suppressed) res.suppressions = [{ kind: 'external', status: 'accepted', justification: f.suppressedBy?.reason || 'Listed in .pqcignore' }];
        return res;
    });
    return {
        $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
        version: '2.1.0',
        runs: [{
            tool: { driver: { name: 'pqc-readiness-check', semanticVersion: VERSION, version: VERSION, informationUri: REPO, rules: ruleIds.map(ruleEntry) } },
            automationDetails: { id: 'pqc-readiness-check/' },
            invocations: [{ executionSuccessful: true, endTimeUtc: report.generatedAt }],
            results,
        }],
    };
}

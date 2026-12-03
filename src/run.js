// runChecks: the one-call library API. Runs any mix of scanners, rates the findings and returns
// the report object. It never writes files and never prints; the CLI does both.
import { readFileSync } from 'node:fs';
import { checkRuntime, scanHosts, parseTarget } from './scan-hosts.js';
import { scanCode } from './scan-code.js';
import { scanNginx } from './scan-nginx.js';
import { scanAws } from './scan-aws.js';
import { mosca as moscaRule, rate, scenarioMatrix, mitigationPlan, overall } from './risk.js';
import { buildJson } from './report.js';

const isStrArray = (v) => Array.isArray(v) && v.every((x) => typeof x === 'string' && x.trim());

export async function runChecks(options = {}) {
    if (options === null || typeof options !== 'object') throw new TypeError('runChecks expects an options object.');
    const { hosts = [], code = [], exclude = [], nginx = null, aws = null, mosca = {}, timeoutMs = 10000, concurrency = 8, onProgress = () => {} } = options;

    if (!isStrArray(hosts) && hosts.length) throw new TypeError('hosts must be an array of host names.');
    if (!isStrArray(code) && code.length) throw new TypeError('code must be an array of paths.');
    if (!Array.isArray(exclude)) throw new TypeError('exclude must be an array of glob patterns.');
    if (!hosts.length && !code.length && !nginx && !aws) throw new Error('Nothing to check: pass hosts, code, nginx or aws.');
    if (!Number.isFinite(timeoutMs) || timeoutMs < 1000 || timeoutMs > 120000) throw new RangeError('timeoutMs must be between 1000 and 120000.');

    const m = moscaRule(mosca); // validates the Mosca inputs before any network work
    const runtime = checkRuntime();
    if (hosts.length && !runtime.ok) {
        throw new Error(`Host checks need Node built with OpenSSL 3.5 or later to offer ML-KEM (this Node ${runtime.node} has OpenSSL ${runtime.openssl}). Check with: node -p process.versions.openssl`);
    }

    const raw = { findings: [], inventory: [], notes: [] };
    const merge = (r) => { raw.findings.push(...r.findings); raw.inventory.push(...r.inventory); raw.notes.push(...r.notes); };

    if (hosts.length) {
        // Parse every host first: a typo fails before any network call, and duplicates are merged.
        const unique = [...new Map(hosts.map((h) => { const p = parseTarget(h); return [`${p.host}:${p.port}`, p]; })).values()];
        onProgress(`Probing ${unique.length} host(s)...`);
        merge(await scanHosts(unique, { timeoutMs, concurrency }));
    }
    if (code.length) { onProgress(`Scanning code in ${code.join(', ')}...`); merge(scanCode(code, { exclude })); }
    if (nginx) {
        onProgress('Reading nginx config...');
        const configText = nginx.configText ?? (nginx.configPath ? readFileSync(nginx.configPath, 'utf8') : null);
        const nginxV = nginx.nginxV ?? (nginx.nginxVPath ? readFileSync(nginx.nginxVPath, 'utf8') : null);
        merge(scanNginx({ configText, nginxV, opensslVersion: nginx.opensslVersion || null }));
    }
    if (aws) {
        const regions = aws.regions?.length ? aws.regions : [aws.region || 'us-east-1'];
        onProgress(`Reading AWS (read-only, ${regions.join(', ')})...`);
        merge(await scanAws({ ...aws, regions }));
    }

    const findings = rate(raw.findings, m);
    return buildJson({
        inputs: {
            hosts, code, exclude, nginx: Boolean(nginx),
            aws: aws ? { profile: aws.profile || null, regions: aws.regions?.length ? aws.regions : [aws.region || 'us-east-1'] } : null,
        },
        mosca: m, summary: overall(findings), scenarios: scenarioMatrix(findings), plan: mitigationPlan(findings),
        findings, inventory: raw.inventory, notes: raw.notes, runtime,
    });
}

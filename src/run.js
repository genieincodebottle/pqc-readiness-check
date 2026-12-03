// runChecks: the one-call library API. Runs any mix of scanners, rates the findings and returns
// the report object. It never writes files and never prints; the CLI does both.
import { readFileSync } from 'node:fs';
import { relative, resolve, isAbsolute, sep } from 'node:path';
import { checkRuntime, scanHosts, parseTarget } from './scan-hosts.js';
import { scanCode } from './scan-code.js';
import { scanNginx } from './scan-nginx.js';
import { scanAws } from './scan-aws.js';
import { scanSsh, parseSshTarget } from './scan-ssh.js';
import { scanJwks, normaliseJwksTarget } from './scan-jwks.js';
import { scanDnssec, normaliseDomain, parseResolver } from './scan-dnssec.js';
import { scanApache, scanHaproxy, scanEnvoy } from './scan-web.js';
import { scanVpn } from './scan-vpn.js';
import { scanK8s } from './scan-k8s.js';
import { scanAzure } from './scan-azure.js';
import { scanGcp, makeGcloud } from './scan-gcp.js';
import { mosca as moscaRule, rate, scenarioMatrix, mitigationPlan, overall } from './risk.js';
import { buildJson } from './report.js';
import { fingerprint, parseIgnore, applySuppressions, compareBaseline } from './suppress.js';

const isStrArray = (v) => Array.isArray(v) && v.every((x) => typeof x === 'string' && x.trim());
// Reports record paths relative to the working folder, so they do not reveal where your home folder is.
const shownPath = (p) => {
    const r = relative(process.cwd(), resolve(p));
    return r && !r.startsWith('..') && !isAbsolute(r) ? r.split(sep).join('/') : r === '' ? '.' : p;
};
const LISTS = ['hosts', 'code', 'ssh', 'jwks', 'dnssec', 'vpn'];
const CONFIGS = { apache: scanApache, haproxy: scanHaproxy, envoy: scanEnvoy };
const configText = (c, name) => {
    const text = c.configText ?? (c.configPath ? readFileSync(c.configPath, 'utf8') : null);
    if (typeof text !== 'string') throw new TypeError(`${name} needs configText or configPath.`);
    return text;
};
const opt = (v, name) => {
    if (v === true) return {};
    if (v == null || v === false) return null;
    if (typeof v !== 'object' || Array.isArray(v)) throw new TypeError(`${name} must be true or an options object.`);
    return v;
};

export async function runChecks(options = {}) {
    if (options === null || typeof options !== 'object') throw new TypeError('runChecks expects an options object.');
    const { exclude = [], nginx = null, aws = null, mosca = {}, timeoutMs = 10000, concurrency = 8, dnsResolver, ignore = null, baseline = null, onProgress = () => {} } = options;
    const lists = Object.fromEntries(LISTS.map((k) => [k, options[k] ?? []]));
    for (const k of LISTS) if (!Array.isArray(lists[k]) || (lists[k].length && !isStrArray(lists[k]))) throw new TypeError(`${k} must be an array of strings.`);
    if (aws?.regions != null && !isStrArray(aws.regions)) throw new TypeError('aws.regions must be an array of region names, such as ["us-east-1", "eu-west-1"].');
    const k8s = opt(options.k8s, 'k8s'), azure = opt(options.azure, 'azure'), gcp = opt(options.gcp, 'gcp');
    for (const [name, v] of [['nginx', nginx], ['aws', aws], ...Object.keys(CONFIGS).map((k) => [k, options[k]])]) {
        if (v != null && v !== false && (typeof v !== 'object' || Array.isArray(v))) throw new TypeError(`${name} must be an options object.`);
    }

    if (!Array.isArray(exclude) || !exclude.every((e) => typeof e === 'string')) throw new TypeError('exclude must be an array of glob patterns.');
    const anyConfig = Object.keys(CONFIGS).some((k) => options[k]);
    if (!LISTS.some((k) => lists[k].length) && !nginx && !aws && !anyConfig && !k8s && !azure && !gcp) {
        throw new Error('Nothing to check: pass hosts, ssh, jwks, dnssec, code, nginx, apache, haproxy, envoy, vpn, aws, k8s, azure or gcp.');
    }
    if (!Number.isFinite(timeoutMs) || timeoutMs < 1000 || timeoutMs > 120000) throw new RangeError('timeoutMs must be between 1000 and 120000.');
    if (!Number.isInteger(concurrency) || concurrency < 1 || concurrency > 64) throw new RangeError('concurrency must be a whole number from 1 to 64.');
    if (dnsResolver != null && typeof dnsResolver !== 'string') throw new TypeError('dnsResolver must be an IP address string.');

    // Parse every target before any network call: a typo fails fast, and duplicates are merged.
    const hostTargets = [...new Map(lists.hosts.map((h) => { const p = parseTarget(h); return [`${p.proto}://${p.host}:${p.port}`, p]; })).values()];
    const sshTargets = [...new Map(lists.ssh.map((h) => { const p = parseSshTarget(h); return [`${p.host}:${p.port}`, p]; })).values()];
    const domains = [...new Set(lists.dnssec.map(normaliseDomain))];
    lists.jwks.forEach(normaliseJwksTarget);
    if (dnsResolver) parseResolver(dnsResolver);
    if (gcp?.project != null && !gcp.gcloud) makeGcloud({ project: gcp.project });

    // Validate the ignore list and baseline before any network work, so a typo fails fast.
    let ignoreEntries = null;
    if (ignore != null) {
        const parsed = typeof ignore === 'string' ? parseIgnore(ignore) : ignore;
        if (!parsed || !Array.isArray(parsed.entries)) throw new TypeError('ignore must be .pqcignore text or the result of parseIgnore().');
        if (parsed.errors?.length) throw new Error(`Ignore file: ${parsed.errors.join('; ')}`);
        ignoreEntries = parsed.entries;
    }
    if (baseline != null && (typeof baseline !== 'object' || !Array.isArray(baseline.findings))) throw new TypeError('baseline must be an earlier JSON report object.');
    if (baseline) {
        const bad = baseline.findings.findIndex((f) => !f || typeof f !== 'object' || typeof f.target !== 'string' || !(typeof f.id === 'string' || typeof f.rule === 'string' || typeof f.fingerprint === 'string'));
        if (bad >= 0) throw new TypeError(`baseline finding ${bad + 1} is not a finding from a pqc-readiness-check report.`);
    }

    const m = moscaRule(mosca); // validates the Mosca inputs before any network work
    const runtime = checkRuntime();
    if (lists.hosts.length && !runtime.ok) {
        throw new Error(`Host checks need Node built with OpenSSL 3.5 or later to offer ML-KEM (this Node ${runtime.node} has OpenSSL ${runtime.openssl}). Check with: node -p process.versions.openssl`);
    }

    const raw = { findings: [], inventory: [], notes: [] };
    const merge = (r) => { raw.findings.push(...r.findings); raw.inventory.push(...r.inventory); raw.notes.push(...r.notes); };

    if (hostTargets.length) { onProgress(`Probing ${hostTargets.length} TLS host(s)...`); merge(await scanHosts(hostTargets, { timeoutMs, concurrency })); }
    if (sshTargets.length) { onProgress(`Probing ${sshTargets.length} SSH server(s)...`); merge(await scanSsh(sshTargets, { timeoutMs })); }
    if (lists.jwks.length) { onProgress(`Reading ${lists.jwks.length} JWKS / OIDC endpoint(s)...`); merge(await scanJwks(lists.jwks, { timeoutMs })); }
    if (domains.length) { onProgress(`Querying DNSKEY for ${domains.length} domain(s)...`); merge(await scanDnssec(domains, { resolver: dnsResolver, timeoutMs: Math.min(timeoutMs, 10000) })); }
    if (lists.code.length) { onProgress(`Scanning code in ${lists.code.join(', ')}...`); merge(scanCode(lists.code, { exclude })); }
    if (nginx) {
        onProgress('Reading nginx config...');
        const nginxV = nginx.nginxV ?? (nginx.nginxVPath ? readFileSync(nginx.nginxVPath, 'utf8') : null);
        merge(scanNginx({ configText: configText(nginx, 'nginx'), nginxV, opensslVersion: nginx.opensslVersion || null }));
    }
    for (const [name, scan] of Object.entries(CONFIGS)) {
        const c = options[name];
        if (!c) continue;
        onProgress(`Reading ${name} config...`);
        merge(scan({ configText: configText(c, name), opensslVersion: c.opensslVersion || null }));
    }
    if (lists.vpn.length) { onProgress('Reading VPN configs...'); merge(scanVpn(lists.vpn)); }
    if (aws) {
        const regions = aws.regions?.length ? aws.regions : [aws.region || 'us-east-1'];
        onProgress(`Reading AWS (read-only, ${regions.join(', ')})...`);
        merge(await scanAws({ ...aws, regions }));
    }
    if (k8s) { onProgress('Reading Kubernetes (read-only)...'); merge(await scanK8s(k8s)); }
    if (azure) { onProgress('Reading Azure (read-only)...'); merge(await scanAzure(azure)); }
    if (gcp) { onProgress('Reading GCP (read-only)...'); merge(await scanGcp(gcp)); }

    let findings = rate(raw.findings, m).map((f) => ({ ...f, fingerprint: fingerprint(f) }));
    let suppressed = [];
    if (ignoreEntries) {
        const s = applySuppressions(findings, ignoreEntries);
        findings = s.active; suppressed = s.suppressed;
        for (const e of s.expired) raw.notes.push(`Ignore entry on line ${e.line} expired on ${e.until}; its findings are active again.`);
        for (const e of s.unused) raw.notes.push(`Ignore entry on line ${e.line} matched nothing; remove it if the problem is fixed.`);
    }
    let baselineSummary = null;
    if (baseline) { const b = compareBaseline(findings, baseline, { suppressed }); findings = b.findings; baselineSummary = b.summary; }
    return buildJson({
        inputs: {
            ...lists, code: lists.code.map(shownPath), vpn: lists.vpn.map(shownPath),
            exclude, nginx: Boolean(nginx), configFile: typeof options.configFile === 'string' ? shownPath(options.configFile) : null,
            apache: Boolean(options.apache), haproxy: Boolean(options.haproxy), envoy: Boolean(options.envoy),
            aws: aws ? { profile: aws.profile || null, regions: aws.regions?.length ? aws.regions : [aws.region || 'us-east-1'] } : null,
            k8s: k8s ? { context: k8s.context || null } : null,
            azure: azure ? { subscription: azure.subscription || null } : null,
            gcp: gcp ? { project: gcp.project || null } : null,
        },
        mosca: m, summary: overall(findings), scenarios: scenarioMatrix(findings), plan: mitigationPlan(findings),
        findings, suppressed, baseline: baselineSummary, inventory: raw.inventory, notes: raw.notes, runtime,
    });
}

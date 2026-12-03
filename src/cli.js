// CLI logic for pqc-check: a thin wrapper over the library's runChecks(). bin/pqc-check.js runs it.
// Exit codes: 0 done, 1 error, 2 a finding at or above --fail-on.
import { readFileSync, writeFileSync, appendFileSync, existsSync, mkdirSync } from 'node:fs';
import { resolve, dirname, relative, isAbsolute } from 'node:path';
import { runChecks } from './run.js';
import { buildMarkdown, buildSummary, VERSION } from './report.js';
import { buildSarif } from './sarif.js';
import { buildCbom } from './cbom.js';
import { buildHtml } from './html.js';
import { SEVERITIES } from './rules.js';

const HELP = `pqc-check ${VERSION}: post-quantum cryptography readiness check (read-only)

Usage
  Live endpoints
  pqc-check hosts <target> [...]             TLS: hybrid ML-KEM, RSA key transport, TLS 1.0/1.1, certificate keys.
                                             Targets: host[:port], smtp:// submission:// imap:// pop3:// (STARTTLS),
                                             postgres://, smtps:// imaps:// pop3s:// ldaps://
  pqc-check ssh <host[:port]> [...]          SSH: post-quantum key exchange, weak kex, RSA/DSA host keys
  pqc-check jwks <url> [...]                 JWKS / OpenID: RSA, EC or post-quantum token signing keys
  pqc-check dnssec <domain> [...]            DNSSEC: RSA or EC zone signing keys

  Files
  pqc-check code <path> [...]                Source, dependencies, Dockerfiles: RSA/ECC, weak crypto, private keys, PQC libs
  pqc-check nginx <nginx-T.txt>              nginx: effective protocols, ciphers, groups, OpenSSL version
  pqc-check apache <file> [...]              Apache httpd: SSLProtocol, SSLCipherSuite, groups
  pqc-check haproxy <haproxy.cfg>            HAProxy: ssl-min-ver, ciphers, curves on TLS binds
  pqc-check envoy <envoy.yaml>               Envoy: TLS minimum version, cipher suites, ECDH curves
  pqc-check vpn <file|folder> [...]          strongSwan, WireGuard, OpenVPN: post-quantum and weak settings

  Cloud (read-only CLIs)
  pqc-check aws                              AWS: CloudFront, ACM, signing keys, KMS, RDS, ELB
  pqc-check k8s                              Kubernetes (experimental): cert-manager keys, ingress-nginx TLS
  pqc-check azure                            Azure (experimental): TLS minimums, Key Vault key types, databases
  pqc-check gcp                              GCP (experimental): SSL policies, certificates, Cloud KMS, Cloud SQL

  pqc-check all --config <file.json>         Any mix of the above from one config file

Output
  --out <path>           Report base path (default ./pqc-report -> .md and .json)
  --html                 Also write <out>.html, a single-file report to open in a browser
  --sarif                Also write <out>.sarif for GitHub, GitLab or Azure DevOps code scanning
  --cbom                 Also write <out>.cdx.json, a CycloneDX 1.6 cryptographic bill of materials
  --summary <file>       Append a short Markdown summary to a file (for CI job summaries)
  --json                 Print the JSON report to stdout

CI
  --fail-on <level>      Exit 2 if any finding is at or above: low|medium|high|critical
  --baseline <file>      An earlier JSON report: findings in it are "unchanged", and --fail-on
                         counts only new ones
  --ignore-file <file>   Accepted findings (default ./.pqcignore if it exists). See README
  --no-ignore            Do not read ./.pqcignore

Options
  --shelf-life <years>   How long your data must stay secret (Mosca x, default 5)
  --migration <years>    How long your migration will take (Mosca y, default 3)
  --horizon <year>       Planning horizon (default 2035, the NIST disallow date)
  --exclude <globs>      code: comma-separated paths to skip, e.g. "test/fixtures/**,*.spec.js"
  --nginx-v <file>       nginx: output of \`nginx -V\` (for the OpenSSL version)
  --openssl <version>    nginx, apache, haproxy: the server's OpenSSL version, if you know it
  --resolver <ip>        dnssec: DNS resolver to ask (default: the system resolver)
  --profile <name>       aws: CLI profile (use a read-only one)
  --region <region>      aws: region (default us-east-1)
  --regions <list>       aws: comma-separated regions
  --context <name>       k8s: kubeconfig context (default: current context)
  --subscription <id>    azure: subscription (default: the az CLI default)
  --project <id>         gcp: project (default: the gcloud default)
  --timeout <ms>         hosts, ssh, jwks: connection timeout (default 10000)
  --concurrency <n>      hosts: hosts probed at once (default 8)
  -h, --help             Show this help
  -v, --version          Show the version

Exit codes: 0 done, 1 error, 2 a finding at or above --fail-on.
`;

const FLAGS = new Set(['json', 'help', 'version', 'html', 'sarif', 'cbom', 'no-ignore']);
const VALUES = new Set(['out', 'summary', 'baseline', 'ignore-file','fail-on', 'shelf-life', 'migration', 'horizon', 'exclude', 'nginx-v', 'openssl', 'resolver', 'profile', 'region', 'regions', 'context', 'subscription', 'project', 'timeout', 'concurrency', 'config']);
const ALIASES = { h: 'help', v: 'version' };

export function parseArgs(argv) {
    const opts = { _: [] };
    for (let i = 0; i < argv.length; i++) {
        const a = argv[i];
        if (a === '--') { opts._.push(...argv.slice(i + 1)); break; }
        if (!a.startsWith('-') || a === '-') { opts._.push(a); continue; }
        let [name, inline] = a.replace(/^--?/, '').split(/=(.*)/s);
        name = ALIASES[name] || name;
        if (FLAGS.has(name)) {
            if (inline !== undefined) throw new Error(`Option --${name} takes no value (got "${a}").`);
            opts[name] = true; continue;
        }
        if (!VALUES.has(name)) throw new Error(`Unknown option "${a}". Run pqc-check --help.`);
        const value = inline !== undefined ? inline : argv[++i];
        if (value === undefined || (inline === undefined && value.startsWith('--'))) throw new Error(`Option --${name} needs a value.`);
        opts[name] = value;
    }
    return opts;
}

const list = (v) => (v ? String(v).split(',').map((s) => s.trim()).filter(Boolean) : []);
function number(v, name, fallback) {
    if (v === undefined) return fallback;
    if (String(v).trim() === '') throw new Error(`--${name} needs a number.`);
    const n = Number(v);
    if (!Number.isFinite(n)) throw new Error(`--${name} must be a number (got "${v}").`);
    return n;
}

export async function main(argv = process.argv.slice(2)) {
    const opts = parseArgs(argv);
    if (opts.version) { process.stdout.write(`${VERSION}\n`); return 0; }
    const [cmd, ...rest] = opts._;
    if (!cmd || opts.help) { process.stdout.write(HELP); return 0; }

    const mosca = { shelfLifeYears: number(opts['shelf-life'], 'shelf-life', 5), migrationYears: number(opts.migration, 'migration', 3), horizonYear: number(opts.horizon, 'horizon', 2035) };
    const run = { mosca, timeoutMs: number(opts.timeout, 'timeout', 10000), concurrency: number(opts.concurrency, 'concurrency', 8), exclude: list(opts.exclude) };
    const awsOpts = () => ({ profile: opts.profile, regions: list(opts.regions).length ? list(opts.regions) : [opts.region || 'us-east-1'] });

    const files = (what) => { if (!rest.length) throw new Error(`${cmd} needs ${what}.`); return rest.map((p) => resolve(p)); };
    const configFiles = () => ({ configText: files('a config file').map((p) => readFileSync(p, 'utf8')).join('\n'), opensslVersion: opts.openssl });

    if (cmd === 'hosts') { if (!rest.length) throw new Error('hosts needs at least one host.'); run.hosts = rest; }
    else if (['ssh', 'jwks', 'dnssec'].includes(cmd)) {
        if (!rest.length) throw new Error(`${cmd} needs at least one ${cmd === 'jwks' ? 'URL' : cmd === 'ssh' ? 'host' : 'domain'}.`);
        run[cmd] = rest;
        if (cmd === 'dnssec') run.dnsResolver = opts.resolver;
    } else if (cmd === 'code') run.code = rest.length ? rest : ['.'];
    else if (cmd === 'nginx') {
        if (!rest[0]) throw new Error('nginx needs a file: save `sudo nginx -T` output and pass its path.');
        run.nginx = { configPath: resolve(rest[0]), nginxVPath: opts['nginx-v'] ? resolve(opts['nginx-v']) : undefined, opensslVersion: opts.openssl };
    } else if (['apache', 'haproxy', 'envoy'].includes(cmd)) run[cmd] = configFiles();
    else if (cmd === 'vpn') run.vpn = files('a config file or folder');
    else if (cmd === 'aws') run.aws = awsOpts();
    else if (cmd === 'k8s') run.k8s = { context: opts.context };
    else if (cmd === 'azure') run.azure = { subscription: opts.subscription };
    else if (cmd === 'gcp') run.gcp = { project: opts.project };
    else if (cmd === 'all') {
        if (!opts.config) throw new Error('all needs --config <file>.');
        let c;
        try { c = JSON.parse(readFileSync(resolve(opts.config), 'utf8').replace(/^﻿/, '')); } catch (e) {
            throw new Error(e instanceof SyntaxError ? `Config ${opts.config} is not valid JSON: ${e.message}` : `Cannot read config ${opts.config}: ${e.code || e.message}`);
        }
        if (!c || typeof c !== 'object' || Array.isArray(c)) throw new Error(`Config ${opts.config} must be a JSON object.`);
        // A single string is accepted where a list is expected ("code": "./src").
        const strList = (k) => {
            const v = c[k];
            if (v == null) return [];
            const arr = Array.isArray(v) ? v : [v];
            if (!arr.every((x) => typeof x === 'string' && x.trim())) throw new Error(`Config "${k}" must be a string or a list of strings.`);
            return arr;
        };
        const section = (k) => {
            const v = c[k];
            if (v == null || v === false) return null;
            if (v === true) return {};
            if (typeof v !== 'object' || Array.isArray(v)) throw new Error(`Config "${k}" must be an object (see examples/pqc.config.example.json).`);
            return v;
        };
        const base = resolve(opts.config, '..');
        run.configFile = relative(process.cwd(), resolve(opts.config)) || opts.config;
        run.hosts = strList('hosts');
        run.code = strList('code').map((p) => resolve(base, p));
        run.exclude = run.exclude.length ? run.exclude : strList('exclude');
        const ng = section('nginx');
        if (ng) run.nginx = { configPath: ng.config && resolve(base, ng.config), nginxVPath: opts['nginx-v'] ? resolve(opts['nginx-v']) : ng.nginxV && resolve(base, ng.nginxV), opensslVersion: opts.openssl || ng.openssl };
        for (const k of ['ssh', 'jwks', 'dnssec']) run[k] = strList(k);
        if (opts.resolver || c.dnsResolver) run.dnsResolver = opts.resolver || c.dnsResolver;
        for (const k of ['apache', 'haproxy', 'envoy']) { const s = section(k); if (s) run[k] = { configPath: s.config && resolve(base, s.config), opensslVersion: opts.openssl || s.openssl }; }
        run.vpn = strList('vpn').map((p) => resolve(base, p));
        const aws = section('aws'), k8s = section('k8s'), azure = section('azure'), gcp = section('gcp');
        // "regions" may be a list or one comma-separated string, like --regions.
        const cfgRegions = typeof aws?.regions === 'string' ? list(aws.regions) : aws?.regions;
        if (aws) run.aws = { profile: opts.profile || aws.profile, regions: list(opts.regions).length ? list(opts.regions) : cfgRegions || [opts.region || aws.region || 'us-east-1'] };
        if (k8s) run.k8s = { context: opts.context || k8s.context };
        if (azure) run.azure = { subscription: opts.subscription || azure.subscription };
        if (gcp) run.gcp = { project: opts.project || gcp.project };
        for (const [k, key] of [['shelfLifeYears', 'shelf-life'], ['migrationYears', 'migration'], ['horizonYear', 'horizon']]) {
            if (opts[key] === undefined && c[k] !== undefined) mosca[k] = c[k];
        }
    } else throw new Error(`Unknown command "${cmd}". Run pqc-check --help.`);

    if (opts['fail-on'] && !SEVERITIES.slice(1).includes(opts['fail-on'])) throw new Error(`--fail-on must be one of ${SEVERITIES.slice(1).join(', ')}.`);

    // Ignore file: an explicit --ignore-file must exist; ./.pqcignore is used when present.
    if (opts['ignore-file'] && opts['no-ignore']) throw new Error('Use either --ignore-file or --no-ignore, not both.');
    const ignorePath = opts['ignore-file'] ? resolve(opts['ignore-file']) : (!opts['no-ignore'] && existsSync('.pqcignore') ? resolve('.pqcignore') : null);
    if (ignorePath) {
        if (!existsSync(ignorePath)) throw new Error(`Ignore file not found: ${ignorePath}`);
        run.ignore = readFileSync(ignorePath, 'utf8');
    }
    if (opts.baseline) {
        let text;
        try { text = readFileSync(resolve(opts.baseline), 'utf8'); } catch (e) { throw new Error(`Cannot read baseline ${opts.baseline}: ${e.code || e.message}`); }
        try { run.baseline = JSON.parse(text); } catch { throw new Error(`Baseline ${opts.baseline} is not a JSON report.`); }
    }

    // Refuse before scanning if a report would overwrite an input (for example --out live with --config live.json).
    const base = resolve(opts.out || 'pqc-report');
    const outputs = ['.md', '.json', '.html', '.sarif', '.cdx.json'].map((e) => `${base}${e}`.toLowerCase());
    const inputs = [
        ['--config', opts.config], ['--baseline', opts.baseline], ['--ignore-file', ignorePath], ['--nginx-v', opts['nginx-v']], ['--summary', opts.summary],
        ...(['nginx', 'apache', 'haproxy', 'envoy', 'vpn'].includes(cmd) ? rest.map((p) => ['input', p]) : []),
        ['nginx config', run.nginx?.configPath], ['nginx -V', run.nginx?.nginxVPath],
        ...['apache', 'haproxy', 'envoy'].map((k) => [`${k} config`, run[k]?.configPath]),
        ...(run.vpn || []).map((p) => ['vpn config', p]),
    ];
    for (const [what, p] of inputs) {
        if (p && outputs.includes(resolve(p).toLowerCase())) throw new Error(`--out ${opts.out || 'pqc-report'} would overwrite the ${what} file ${p}. Choose another --out.`);
    }

    const log = (s) => { if (!opts.json) process.stderr.write(`${s}\n`); };
    const report = await runChecks({ ...run, onProgress: log });

    mkdirSync(dirname(base), { recursive: true });
    const written = [];
    const write = (ext, content) => { writeFileSync(`${base}${ext}`, content); written.push(`${base}${ext}`); };
    write('.md', buildMarkdown(report));
    write('.json', JSON.stringify(report, null, 2));
    if (opts.html) write('.html', buildHtml(report));
    if (opts.sarif) write('.sarif', JSON.stringify(buildSarif(report), null, 2));
    if (opts.cbom) write('.cdx.json', JSON.stringify(buildCbom(report), null, 2));
    if (opts.summary) appendFileSync(resolve(opts.summary), `${buildSummary(report)}\n`);

    if (opts.json) process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    else {
        const c = report.summary.counts;
        log(`\nHighest severity: ${report.summary.worst.toUpperCase()}  (critical ${c.critical}, high ${c.high}, medium ${c.medium}, low ${c.low}, info ${c.info})`);
        if (report.baseline) log(`Baseline: ${report.baseline.new} new, ${report.baseline.unchanged} unchanged, ${report.baseline.fixed} fixed`);
        if (report.suppressed.length) log(`Suppressed by ignore file: ${report.suppressed.length}`);
        for (const p of report.plan.slice(0, 5)) log(`  [${p.severity.toUpperCase()}] ${p.title}`);
        if (report.plan.length > 5) log(`  ...and ${report.plan.length - 5} more in the report`);
        // Short paths inside the current folder, full paths elsewhere.
        const shown = (p) => { const r = relative(process.cwd(), p); return r && !r.startsWith('..') && !isAbsolute(r) ? r : p; };
        log(`\nReports:\n${written.map((w) => `  ${shown(w)}`).join('\n')}`);
    }

    if (opts['fail-on']) {
        const limit = SEVERITIES.indexOf(opts['fail-on']);
        // With a baseline, only findings that are new since then fail the run.
        const counted = report.findings.filter((f) => !report.baseline || f.baselineState === 'new');
        if (counted.some((f) => SEVERITIES.indexOf(f.severity) >= limit)) return 2;
    }
    return 0;
}

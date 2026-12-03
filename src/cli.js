// CLI logic for pqc-check: a thin wrapper over the library's runChecks(). bin/pqc-check.js runs it.
// Exit codes: 0 done, 1 error, 2 a finding at or above --fail-on.
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { runChecks } from './run.js';
import { buildMarkdown, VERSION } from './report.js';
import { SEVERITIES } from './rules.js';

const HELP = `pqc-check ${VERSION}: post-quantum cryptography readiness check (read-only)

Usage
  pqc-check hosts <host[:port]> [...]        TLS: hybrid ML-KEM, RSA key transport, TLS 1.0/1.1, certificate keys
  pqc-check code <path> [...]                Source: RSA/ECC/weak crypto, committed private keys, PQC already used
  pqc-check nginx <nginx-T.txt>              nginx: effective protocols, ciphers, groups, OpenSSL version
  pqc-check aws                              AWS (read-only CLI): CloudFront, ACM, signing keys, KMS, RDS, ELB
  pqc-check all --config <file.json>         Any mix of the above from one config file

Options
  --out <path>           Report base path (default ./pqc-report -> .md and .json)
  --json                 Print the JSON report to stdout
  --fail-on <level>      Exit 2 if any finding is at or above: low|medium|high|critical
  --shelf-life <years>   How long your data must stay secret (Mosca x, default 5)
  --migration <years>    How long your migration will take (Mosca y, default 3)
  --horizon <year>       Planning horizon (default 2035, the NIST disallow date)
  --exclude <globs>      code: comma-separated paths to skip, e.g. "test/fixtures/**,*.spec.js"
  --nginx-v <file>       nginx: output of \`nginx -V\` (for the OpenSSL version)
  --openssl <version>    nginx: its OpenSSL version, if you know it
  --profile <name>       aws: CLI profile (use a read-only one)
  --region <region>      aws: region (default us-east-1)
  --regions <list>       aws: comma-separated regions
  --timeout <ms>         hosts: handshake timeout (default 10000)
  --concurrency <n>      hosts: hosts probed at once (default 8)
  -h, --help             Show this help
  -v, --version          Show the version

Exit codes: 0 done, 1 error, 2 a finding at or above --fail-on.
`;

const FLAGS = new Set(['json', 'help', 'version']);
const VALUES = new Set(['out', 'fail-on', 'shelf-life', 'migration', 'horizon', 'exclude', 'nginx-v', 'openssl', 'profile', 'region', 'regions', 'timeout', 'concurrency', 'config']);
const ALIASES = { h: 'help', v: 'version' };

export function parseArgs(argv) {
    const opts = { _: [] };
    for (let i = 0; i < argv.length; i++) {
        const a = argv[i];
        if (a === '--') { opts._.push(...argv.slice(i + 1)); break; }
        if (!a.startsWith('-') || a === '-') { opts._.push(a); continue; }
        let [name, inline] = a.replace(/^--?/, '').split(/=(.*)/s);
        name = ALIASES[name] || name;
        if (FLAGS.has(name)) { opts[name] = true; continue; }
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

    if (cmd === 'hosts') { if (!rest.length) throw new Error('hosts needs at least one host.'); run.hosts = rest; }
    else if (cmd === 'code') run.code = rest.length ? rest : ['.'];
    else if (cmd === 'nginx') {
        if (!rest[0]) throw new Error('nginx needs a file: save `sudo nginx -T` output and pass its path.');
        run.nginx = { configPath: resolve(rest[0]), nginxVPath: opts['nginx-v'] ? resolve(opts['nginx-v']) : undefined, opensslVersion: opts.openssl };
    } else if (cmd === 'aws') run.aws = awsOpts();
    else if (cmd === 'all') {
        if (!opts.config) throw new Error('all needs --config <file>.');
        const c = JSON.parse(readFileSync(resolve(opts.config), 'utf8'));
        const base = resolve(opts.config, '..');
        run.hosts = c.hosts || [];
        run.code = (c.code || []).map((p) => resolve(base, p));
        run.exclude = run.exclude.length ? run.exclude : c.exclude || [];
        if (c.nginx) run.nginx = { configPath: c.nginx.config && resolve(base, c.nginx.config), nginxVPath: c.nginx.nginxV && resolve(base, c.nginx.nginxV), opensslVersion: c.nginx.openssl };
        if (c.aws) run.aws = { profile: opts.profile || c.aws.profile, regions: list(opts.regions).length ? list(opts.regions) : c.aws.regions || [c.aws.region || 'us-east-1'] };
        for (const [k, key] of [['shelfLifeYears', 'shelf-life'], ['migrationYears', 'migration'], ['horizonYear', 'horizon']]) {
            if (opts[key] === undefined && c[k] !== undefined) mosca[k] = c[k];
        }
    } else throw new Error(`Unknown command "${cmd}". Run pqc-check --help.`);

    if (opts['fail-on'] && !SEVERITIES.slice(1).includes(opts['fail-on'])) throw new Error(`--fail-on must be one of ${SEVERITIES.slice(1).join(', ')}.`);

    const log = (s) => { if (!opts.json) process.stderr.write(`${s}\n`); };
    const report = await runChecks({ ...run, onProgress: log });

    const base = resolve(opts.out || 'pqc-report');
    writeFileSync(`${base}.json`, JSON.stringify(report, null, 2));
    writeFileSync(`${base}.md`, buildMarkdown(report));

    if (opts.json) process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    else {
        const c = report.summary.counts;
        log(`\nHighest severity: ${report.summary.worst.toUpperCase()}  (critical ${c.critical}, high ${c.high}, medium ${c.medium}, low ${c.low}, info ${c.info})`);
        for (const p of report.plan.slice(0, 5)) log(`  [${p.severity.toUpperCase()}] ${p.title}`);
        if (report.plan.length > 5) log(`  ...and ${report.plan.length - 5} more in the report`);
        log(`\nReport: ${base}.md\nJSON:   ${base}.json`);
    }

    if (opts['fail-on']) {
        const limit = SEVERITIES.indexOf(opts['fail-on']);
        if (report.findings.some((f) => SEVERITIES.indexOf(f.severity) >= limit)) return 2;
    }
    return 0;
}

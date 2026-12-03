#!/usr/bin/env node
// pqc-check: trace where cryptography is used, rate the post-quantum risk, write a mitigation plan.
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { checkRuntime, scanHosts } from '../src/scan-hosts.js';
import { scanCode } from '../src/scan-code.js';
import { scanNginx } from '../src/scan-nginx.js';
import { scanAws } from '../src/scan-aws.js';
import { mosca as moscaRule, rate, scenarioMatrix, mitigationPlan, overall } from '../src/risk.js';
import { buildJson, buildMarkdown, VERSION } from '../src/report.js';
import { SEVERITIES } from '../src/rules.js';

const HELP = `pqc-check ${VERSION}: post-quantum readiness check (read-only)

Usage
  pqc-check hosts <host[:port]> [...]        TLS: hybrid ML-KEM, RSA key transport, TLS 1.0/1.1, certificate key
  pqc-check code <dir> [...]                 Source: RSA/ECC/weak crypto, committed private keys, PQC already used
  pqc-check nginx <nginx-T.txt>              nginx: effective protocols, ciphers, curves, OpenSSL version
  pqc-check aws                              AWS (read-only CLI): CloudFront, ACM, signing keys, KMS, RDS, ELB
  pqc-check all --config pqc.config.json     Any mix of the above from one config file

Options
  --out <path>         Report base path (default ./pqc-report -> pqc-report.md + pqc-report.json)
  --json               Print the JSON report to stdout instead of the summary
  --shelf-life <years> How long your data must stay secret (Mosca x, default 5)
  --migration <years>  How long your migration will take (Mosca y, default 3)
  --horizon <year>     Planning horizon (default 2035, NIST disallow date)
  --fail-on <level>    Exit 2 if any finding is at or above: low|medium|high|critical
  --nginx-v <file>     Output of \`nginx -V\` (for the OpenSSL version)
  --openssl <version>  nginx's OpenSSL version, if you know it
  --profile <name>     AWS CLI profile (use a read-only one)
  --region <region>    AWS region (default us-east-1)
  --timeout <ms>       TLS handshake timeout (default 10000)
`;

function parseArgs(argv) {
    const opts = { _: [] };
    for (let i = 0; i < argv.length; i++) {
        const a = argv[i];
        if (a === '--json' || a === '-h' || a === '--help') opts[a.replace(/^-+/, '')] = true;
        else if (a.startsWith('--')) opts[a.slice(2)] = argv[++i];
        else opts._.push(a);
    }
    return opts;
}

const num = (v, d) => (v === undefined ? d : Number(v));
const readMaybe = (p) => (p ? readFileSync(resolve(p), 'utf8') : null);

async function main() {
    const opts = parseArgs(process.argv.slice(2));
    const [cmd, ...rest] = opts._;
    if (!cmd || opts.help || opts.h) { process.stdout.write(HELP); return 0; }

    const runtime = checkRuntime();
    let plan = { hosts: [], code: [], nginx: null, aws: null };
    let moscaIn = { shelfLifeYears: num(opts['shelf-life'], 5), migrationYears: num(opts.migration, 3), horizonYear: num(opts.horizon, 2035) };

    if (cmd === 'hosts') plan.hosts = rest;
    else if (cmd === 'code') plan.code = rest.length ? rest : ['.'];
    else if (cmd === 'nginx') plan.nginx = { config: rest[0], nginxV: opts['nginx-v'], openssl: opts.openssl };
    else if (cmd === 'aws') plan.aws = { profile: opts.profile, region: opts.region || 'us-east-1' };
    else if (cmd === 'all') {
        if (!opts.config) throw new Error('all needs --config <file>');
        const c = JSON.parse(readFileSync(resolve(opts.config), 'utf8'));
        plan = { hosts: c.hosts || [], code: c.code || [], nginx: c.nginx || null, aws: c.aws || null };
        moscaIn = { shelfLifeYears: num(opts['shelf-life'], c.shelfLifeYears ?? 5), migrationYears: num(opts.migration, c.migrationYears ?? 3), horizonYear: num(opts.horizon, c.horizonYear ?? 2035) };
    } else throw new Error(`Unknown command "${cmd}". Run pqc-check --help.`);

    if (plan.hosts.length && !runtime.ok) {
        throw new Error(`Host checks need Node built with OpenSSL 3.5 or later to offer ML-KEM (this Node ${runtime.node} has OpenSSL ${runtime.openssl}). Check a Node install with: node -p process.versions.openssl`);
    }
    if (plan.nginx && !plan.nginx.config) throw new Error('nginx needs a file: save `sudo nginx -T` output and pass its path.');

    const raw = { findings: [], inventory: [], notes: [] };
    const merge = (r) => { raw.findings.push(...r.findings); raw.inventory.push(...r.inventory); raw.notes.push(...r.notes); };
    const log = (s) => { if (!opts.json) process.stderr.write(s + '\n'); };

    if (plan.hosts.length) { log(`Probing ${plan.hosts.length} host(s)...`); merge(await scanHosts(plan.hosts, { timeoutMs: num(opts.timeout, 10000) })); }
    if (plan.code.length) { log(`Scanning code in ${plan.code.join(', ')}...`); merge(scanCode(plan.code.map((d) => resolve(d)))); }
    if (plan.nginx) {
        log('Reading nginx config...');
        merge(scanNginx({ configText: readMaybe(plan.nginx.config), nginxV: readMaybe(plan.nginx.nginxV), opensslVersion: plan.nginx.openssl || null }));
    }
    if (plan.aws) { log(`Reading AWS (read-only, region ${plan.aws.region})...`); merge(await scanAws(plan.aws)); }

    const m = moscaRule(moscaIn);
    const findings = rate(raw.findings, m);
    const report = buildJson({
        inputs: { hosts: plan.hosts, code: plan.code, nginx: Boolean(plan.nginx), aws: plan.aws },
        mosca: m, summary: overall(findings), scenarios: scenarioMatrix(findings), plan: mitigationPlan(findings),
        findings, inventory: raw.inventory, notes: raw.notes, runtime,
    });

    const base = resolve(opts.out || 'pqc-report');
    writeFileSync(`${base}.json`, JSON.stringify(report, null, 2));
    writeFileSync(`${base}.md`, buildMarkdown(report));

    if (opts.json) process.stdout.write(JSON.stringify(report, null, 2) + '\n');
    else {
        const c = report.summary.counts;
        log(`\nHighest severity: ${report.summary.worst.toUpperCase()}  (critical ${c.critical}, high ${c.high}, medium ${c.medium}, low ${c.low}, info ${c.info})`);
        for (const p of report.plan.slice(0, 5)) log(`  [${p.severity.toUpperCase()}] ${p.title}`);
        log(`\nReport: ${base}.md\nJSON:   ${base}.json`);
    }

    if (opts['fail-on']) {
        const limit = SEVERITIES.indexOf(opts['fail-on']);
        if (limit < 0) throw new Error(`--fail-on must be one of ${SEVERITIES.slice(1).join(', ')}`);
        if (findings.some((f) => SEVERITIES.indexOf(f.severity) >= limit)) return 2;
    }
    return 0;
}

main().then((code) => process.exit(code)).catch((e) => { process.stderr.write(`pqc-check: ${e.message}\n`); process.exit(1); });

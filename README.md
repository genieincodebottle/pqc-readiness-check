# Post-Quantum Cryptography (PQC) Readiness Check

![Node](https://img.shields.io/badge/Node-22%2B-blue)
![Dependencies](https://img.shields.io/badge/Dependencies-0-brightgreen)
![Mode](https://img.shields.io/badge/Mode-Read--only-orange)
![License](https://img.shields.io/badge/License-MIT-green)

> **Background:** [Moving from RSA to post-quantum cryptography](https://aimlcompanion.ai/blog/moving-from-rsa-to-post-quantum-cryptography-2026) on [AI-ML Companion](https://aimlcompanion.ai/) explains the threat, the new NIST algorithms and how to migrate, in plain language.

RSA and elliptic-curve cryptography protect most key exchange and digital signatures today. NIST plans to deprecate them after 2030 and disallow them after 2035 ([IR 8547](https://csrc.nist.gov/pubs/ir/8547/final)). Traffic recorded now can be decrypted once a large quantum computer exists, and a classical breakthrough would break them sooner.

**This tool finds where your systems depend on RSA and elliptic curves, rates the risk, and gives you a step-by-step mitigation plan.** It only reads; it never changes anything. Use it as a command-line tool or as a JavaScript library.

---

## Contents

- [What it checks](#what-it-checks)
- [Install and run](#install-and-run)
- [What you get](#what-you-get)
- [Commands and options](#commands-and-options)
- [Use as a library](#use-as-a-library)
- [How risk is rated](#how-risk-is-rated)
- [Safety](#safety)
- [Limits](#limits)

---

## What it checks

| Source | Checks |
|---|---|
| **Websites and APIs** | Hybrid post-quantum key exchange (X25519MLKEM768), RSA key exchange with no forward secrecy, TLS 1.0/1.1, certificate key types (including servers that hold both an ECDSA and an RSA certificate) |
| **Source code** | RSA and ECC encryption, keys and signatures (RS256, ES256, ...), weak hashes and ciphers, legacy TLS, committed private keys. 12 languages plus Terraform, YAML, Dockerfiles and `.env` |
| **nginx** | Effective TLS protocols, ciphers and key-exchange groups per server (following `include` files), and whether its OpenSSL supports ML-KEM |
| **AWS** | CloudFront, ACM certificates, signed-URL keys, KMS keys, RDS and Aurora, load balancers, across regions |

---

## Install and run

### 1. Check Node.js

```bash
node -v                          # must print v22 or later
node -p process.versions.openssl # must print 3.5 or later (needed for website checks)
```

If either is lower, or `node` is not found, install the current LTS version from [nodejs.org](https://nodejs.org) and open a new terminal.

### 2. Pick how to run it

| Way | Setup | Then run checks with |
|---|---|---|
| **Run once, no install** (easiest) | Nothing | `npx pqc-readiness-check` |
| **Install the command** (for regular use) | `npm install -g pqc-readiness-check` | `pqc-check` |
| **From the source code** | `git clone https://github.com/genieincodebottle/pqc-readiness-check.git` then `cd pqc-readiness-check` | `node bin/pqc-check.js` |

All three run the same tool. The examples below use `pqc-check`; if you did not install it, use `npx pqc-readiness-check` in its place.

### 3. Run your first check

Replace `your-domain.com` with your own website or API. A full URL such as `https://your-domain.com/` works too.

```bash
npx pqc-readiness-check hosts your-domain.com
```

The first time, `npx` asks `Ok to proceed? (y)`. Type `y`. The report is saved as `pqc-report.md` and `pqc-report.json` in the folder you ran the command from. Open the `.md` file in any editor or Markdown viewer.

For example, `hosts example.com` printed this on 2026-12-03:

```
Highest severity: HIGH  (critical 0, high 2, medium 1, low 1, info 1)
  [HIGH] Endpoint accepts TLS 1.0 or 1.1
  [HIGH] Endpoint accepts RSA key transport (TLS 1.2 cipher suites without ECDHE)
  [MEDIUM] Server certificate uses an RSA key
  [LOW] Server certificate uses an elliptic-curve key

Report: pqc-report.md
JSON:   pqc-report.json
```

The info finding is good news: the site already accepts hybrid post-quantum key exchange.

### If something goes wrong

| You see | Fix |
|---|---|
| `pqc-check` is not recognized | It is not installed. Run `npm install -g pqc-readiness-check`, or use `npx pqc-readiness-check` instead |
| PowerShell: running scripts is disabled | Run `pqc-check.cmd` instead of `pqc-check`, or use Command Prompt |
| `No matching version found` right after a new release | npm is still processing it. Wait a few minutes, then add `--prefer-online` after `npx` |
| `Host checks need Node built with OpenSSL 3.5 or later` | Install the current Node.js LTS from [nodejs.org](https://nodejs.org) |
| A host shows as unreachable | Check the spelling of the domain, and that you can open it in a browser from the same machine |

---

## What you get

A Markdown report for people and a JSON file for tools. See the [sample report](examples/sample-report.md).

| Section | Tells you |
|---|---|
| Summary | Findings by severity |
| Scenarios | What breaks under a quantum computer, a factoring break, or a discrete-log break, and whether recorded data is exposed |
| Mitigation plan | One item per problem, ordered by urgency, with **Now / Next / Planned** steps |
| Findings | Evidence, impact and what breaks each one |
| Inventory | Every endpoint, file, key and resource found |

---

## Commands and options

Every value below is a placeholder. Use your own domains, folders, files, AWS profile and regions. Without the global install, write `npx pqc-readiness-check` where it says `pqc-check`.

| Command | Example | Before you run it |
|---|---|---|
| `hosts` | `pqc-check hosts your-domain.com api.your-domain.com:8443` | Nothing. Any site you can reach from your machine |
| `code` | `pqc-check code ./src --exclude "test/fixtures/**"` | Point it at your project folder |
| `nginx` | `pqc-check nginx nginx-T.txt --nginx-v nginx-V.txt` | On the nginx server, save the config first: `sudo nginx -T > nginx-T.txt` and `nginx -V 2> nginx-V.txt`. Copy both files to where you run the check |
| `aws` | `pqc-check aws --profile your-readonly-profile --regions us-east-1,eu-west-1` | Install the [AWS CLI](https://aws.amazon.com/cli/) and sign in (`aws configure`). A read-only profile is enough |
| `all` | `pqc-check all --config pqc.config.json` | Copy the [example config](examples/pqc.config.example.json) and fill in your own values |

| Option | Purpose |
|---|---|
| `--fail-on high` | Exit with code 2 on high or critical findings, for CI |
| `--shelf-life 10 --migration 3` | Years your data must stay secret, and years to migrate (default 5 and 3) |
| `--out reports/pqc` | Report file name (default `pqc-report`) |
| `--json` | Print JSON instead of the summary |

Run `pqc-check --help` for the full list. Exit codes: 0 done, 1 error, 2 a finding at or above `--fail-on`.

---

## Use as a library

```bash
npm install pqc-readiness-check
```

```js
import { writeFile } from 'node:fs/promises';
import { runChecks, buildMarkdown } from 'pqc-readiness-check';

const report = await runChecks({
    hosts: ['your-domain.com'],
    code: ['./src'],
    mosca: { shelfLifeYears: 10, migrationYears: 3 },
});

console.log(report.summary.worst);   // highest severity, for example 'high'
console.log(report.plan[0]?.title);  // the most urgent fix, if any
await writeFile('pqc-report.md', buildMarkdown(report));
```

`runChecks` returns the report object and never writes files. Each scanner (`scanHosts`, `scanCode`, `scanNginx`, `scanAws`), the risk engine and the rules are exported too, with TypeScript types.

---

## How risk is rated

- **Key exchange first.** Recorded traffic can be decrypted later, so missing post-quantum key exchange is more urgent than RSA signatures, which can only be forged once a break exists.
- **Mosca's rule.** If the years your data must stay secret plus the years your migration takes run past 2035, findings that expose recorded data move up one severity level.
- **Symmetric crypto is fine.** AES, SHA-256 and HMAC are not flagged for quantum risk; NIST keeps them approved.

The rules live in [src/rules.js](src/rules.js) as plain data you can read and adjust.

---

## Safety

- **Read-only.** Host checks are normal TLS handshakes. The AWS scanner can only call `list`, `get` and `describe` operations.
- **Local only.** No telemetry, no uploads.
- **No secrets printed.** Private keys and `.env` lines are never shown, and long strings in code snippets are redacted.
- Reports and `nginx -T` output describe your infrastructure, so keep them private (they are git-ignored).

Found a security problem? See [SECURITY.md](SECURITY.md).

---

## Limits

- It checks only what you point it at. For the hop between a CDN and your origin server, see [docs/ORIGIN_PROBE.md](docs/ORIGIN_PROBE.md).
- Code findings are pattern matches: review each line. It does not replace a security review.

---

## License

[MIT](LICENSE). Changes are listed in the [changelog](CHANGELOG.md). Contributions welcome: run `npm test` before opening a pull request.

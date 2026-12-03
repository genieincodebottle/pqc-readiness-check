# Post-Quantum Cryptography (PQC) Readiness Check

![Node](https://img.shields.io/badge/Node-22%2B-blue)
![Dependencies](https://img.shields.io/badge/Dependencies-0-brightgreen)
![Mode](https://img.shields.io/badge/Mode-Read--only-orange)
![License](https://img.shields.io/badge/License-MIT-green)

> **Background:** [Moving from RSA to post-quantum cryptography](https://aimlcompanion.ai/blog/moving-from-rsa-to-post-quantum-cryptography-2026) on [AI-ML Companion](https://aimlcompanion.ai/) explains the threat, the new NIST algorithms and how to migrate, in plain language.

RSA and elliptic-curve cryptography protect most key exchange and digital signatures today. NIST plans to deprecate them after 2030 and disallow them after 2035 ([IR 8547](https://csrc.nist.gov/pubs/ir/8547/final)). Traffic recorded now can be decrypted once a large quantum computer exists, and a classical breakthrough would break them sooner.

**This tool finds where your systems depend on RSA and elliptic curves, rates the risk, and gives you a step-by-step mitigation plan.** It only reads; it never changes anything.

---

## Contents

- [What it checks](#what-it-checks)
- [Quick start](#quick-start)
- [What you get](#what-you-get)
- [Commands and options](#commands-and-options)
- [How risk is rated](#how-risk-is-rated)
- [Safety](#safety)
- [Limits](#limits)

---

## What it checks

| Source | Checks |
|---|---|
| **Websites and APIs** | Hybrid post-quantum key exchange (X25519MLKEM768), RSA key exchange with no forward secrecy, TLS 1.0/1.1, certificate key type |
| **Source code** | RSA and ECC encryption, keys and signatures (RS256, ES256, ...), weak hashes and ciphers, legacy TLS, committed private keys. 12 languages plus Terraform and YAML |
| **nginx** | Effective TLS protocols, ciphers and curves per server, and whether its OpenSSL supports ML-KEM |
| **AWS** | CloudFront, ACM certificates, signed-URL keys, KMS keys, RDS, load balancers |

---

## Quick start

Needs Node 22 or later. Check that it can offer ML-KEM with `node -p process.versions.openssl` (3.5 or later).

```bash
git clone https://github.com/genieincodebottle/pqc-readiness-check.git
cd pqc-readiness-check
node bin/pqc-check.js hosts example.com
```

Output for example.com on 2026-12-03:

```
Highest severity: HIGH  (critical 0, high 2, medium 0, low 1, info 1)
  [HIGH] Endpoint accepts TLS 1.0 or 1.1
  [HIGH] Endpoint accepts RSA key transport (TLS 1.2 cipher suites without ECDHE)
  [LOW] Server certificate uses an elliptic-curve key

Report: pqc-report.md
JSON:   pqc-report.json
```

The info finding is good news: the site already accepts hybrid post-quantum key exchange.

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

| Command | Example |
|---|---|
| `hosts` | `node bin/pqc-check.js hosts example.com api.example.com:8443` |
| `code` | `node bin/pqc-check.js code ./src` |
| `nginx` | `sudo nginx -T > nginx-T.txt` then `node bin/pqc-check.js nginx nginx-T.txt --nginx-v nginx-V.txt` |
| `aws` | `node bin/pqc-check.js aws --profile readonly --region us-east-1` |
| `all` | `node bin/pqc-check.js all --config pqc.config.json` ([example config](examples/pqc.config.example.json)) |

| Option | Purpose |
|---|---|
| `--fail-on high` | Exit with code 2 on high or critical findings, for CI |
| `--shelf-life 10 --migration 3` | Years your data must stay secret, and years to migrate (default 5 and 3) |
| `--out report` | Report file name (default `pqc-report`) |
| `--json` | Print JSON instead of the summary |

Run `node bin/pqc-check.js --help` for the full list.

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
- **No secrets printed.** Committed private keys are reported by file and line, never shown.
- Reports and `nginx -T` output describe your infrastructure, so keep them private (they are git-ignored).

---

## Limits

- It checks only what you point it at. For the hop between a CDN and your origin server, see [docs/ORIGIN_PROBE.md](docs/ORIGIN_PROBE.md).
- Code findings are pattern matches: review each line. It does not replace a security review.

---

## License

[MIT](LICENSE). Contributions welcome: run `npm test` before opening a pull request.

# Post-Quantum Cryptography (PQC) Readiness Check

[![npm](https://img.shields.io/npm/v/pqc-readiness-check?color=blue)](https://www.npmjs.com/package/pqc-readiness-check)
[![test](https://github.com/genieincodebottle/pqc-readiness-check/actions/workflows/test.yml/badge.svg)](https://github.com/genieincodebottle/pqc-readiness-check/actions/workflows/test.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/genieincodebottle/pqc-readiness-check/badge)](https://scorecard.dev/viewer/?uri=github.com/genieincodebottle/pqc-readiness-check)
[![License](https://img.shields.io/badge/License-MIT-green)](LICENSE)

> **Background:** [Moving from RSA to post-quantum cryptography](https://aimlcompanion.ai/blog/moving-from-rsa-to-post-quantum-cryptography-2026) on [AI-ML Companion](https://aimlcompanion.ai/) explains the threat and how to migrate, in plain language.

RSA and elliptic-curve cryptography protect most connections and signatures today. NIST will deprecate them after 2030 and disallow them after 2035 ([IR 8547](https://csrc.nist.gov/pubs/ir/8547/final)), because a large quantum computer could break them, including traffic recorded now.

**This tool finds where you still depend on them, rates the risk, and gives you a step-by-step plan.** It only reads and never changes anything. Free, open source, no dependencies.

![Installing pqc-readiness-check with npm, scanning a website and a code folder, then opening the HTML report](https://raw.githubusercontent.com/genieincodebottle/pqc-readiness-check/main/assets/demo.gif)

## Quick start

**1. Install Node.js 22 or later.** It comes with `npm`, which installs the tool.

| Your system | Command |
|---|---|
| Windows | `winget install OpenJS.NodeJS.LTS` |
| macOS | `brew install node` |
| Linux | Follow [nodejs.org/download](https://nodejs.org/en/download) (distribution packages are often too old) |

Or download the LTS installer from [nodejs.org](https://nodejs.org). Then open a **new** terminal and check that `node -v` prints v22 or later.

**2. Install the tool:**

```bash
npm install -g pqc-readiness-check
```

This adds the `pqc-check` command. Check it with `pqc-check --version`.

**3. Check your website.** Replace `your-domain.com` with your own:

```bash
pqc-check hosts your-domain.com --html
```

**4. Open `pqc-report.html`** (saved in the folder you ran the command from) in your browser. It lists what to fix first.

**Prefer not to install?** Skip step 2 and put `npx pqc-readiness-check` in place of `pqc-check`: `npx pqc-readiness-check hosts your-domain.com --html`. The first time, `npx` asks `Ok to proceed? (y)`; type `y`.

### Other ways to run it

**From the source code.** There are no dependencies, so there is nothing to install after cloning:

```bash
git clone https://github.com/genieincodebottle/pqc-readiness-check.git
cd pqc-readiness-check
node bin/pqc-check.js hosts your-domain.com --html
npm test        # optional: run the test suite
```

**With Docker** (no Node.js needed). The report is saved in the current folder:

```bash
docker run --rm -v "$PWD:/scan" ghcr.io/genieincodebottle/pqc-readiness-check hosts your-domain.com --html
```

## What it checks

| Where | What |
|---|---|
| Websites, APIs, mail, databases | Post-quantum key exchange (hybrid ML-KEM), old TLS, RSA key exchange, certificate keys |
| SSH servers | Post-quantum key exchange, weak algorithms, host keys |
| Login tokens (JWKS) and DNSSEC | Whether signing keys are RSA, elliptic-curve or post-quantum |
| Source code and dependencies | RSA and elliptic-curve use, weak hashes, committed private keys, crypto libraries, Docker base images |
| Server and VPN configs | nginx, Apache, HAProxy, Envoy, strongSwan, WireGuard, OpenVPN |
| Cloud | AWS. Azure, GCP and Kubernetes (experimental). Read-only |

## Common commands

Without a global install, use `npx pqc-readiness-check` where it says `pqc-check`.

| To check | Run |
|---|---|
| Websites and APIs | `pqc-check hosts your-domain.com api.your-domain.com` |
| A mail server | `pqc-check hosts submission://mail.your-domain.com` |
| SSH servers | `pqc-check ssh your-server.com` |
| Your code | `pqc-check code ./src` |
| An AWS account | `pqc-check aws --profile your-readonly-profile` |
| Everything at once | `pqc-check all --config pqc.config.json` ([example config](examples/pqc.config.example.json)) |

Add `--html` for a browser report, `--sarif` for code scanning, or `--cbom` for a cryptographic bill of materials. All commands, options and formats are in the **[usage guide](docs/USAGE.md)**.

## Use in CI

```yaml
steps:
  - uses: actions/checkout@v4
  - uses: genieincodebottle/pqc-readiness-check@v0
    with:
      command: code
      fail-on: high
```

The GitHub Action adds a summary to each run, shows findings in code scanning, and saves the reports. With `.pqcignore` and `--baseline`, it fails only on new problems. See [Use in CI](docs/USAGE.md#use-in-ci).

## Use as a library

```js
import { runChecks } from 'pqc-readiness-check';

const report = await runChecks({ hosts: ['your-domain.com'], code: ['./src'] });
console.log(report.summary.worst, report.plan[0]?.title);
```

TypeScript types included. See [Use as a library](docs/USAGE.md#use-as-a-library).

## Safety

- **Read-only.** Website checks are normal connections; SSH checks never log in; cloud checks can only run read commands, enforced in the code.
- **Private.** No telemetry and no uploads. Keys and secrets are never printed.
- **Keep reports private.** They describe your infrastructure.

## If something goes wrong

| You see | Fix |
|---|---|
| `Host checks need Node built with OpenSSL 3.5 or later` | Install the current Node.js LTS from [nodejs.org](https://nodejs.org) |
| `pqc-check` is not recognized (or "command not found") | Open a new terminal after installing. If it still fails, use `npx pqc-readiness-check` instead |
| PowerShell: running scripts is disabled | Run `pqc-check.cmd`, or use Command Prompt |
| A host shows as unreachable | Check the spelling, and that the site opens in your browser |

More in [troubleshooting](docs/USAGE.md#troubleshooting).

## More

[Usage guide](docs/USAGE.md) · [All rules](docs/RULES.md) · [Changelog](CHANGELOG.md) · [Roadmap](docs/ROADMAP.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

[MIT](LICENSE) licensed. Created and maintained by Rajesh Srivastava ([@genieincodebottle](https://github.com/genieincodebottle)). Contributions welcome, from false-positive reports to new scanners.

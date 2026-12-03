# Usage guide

The full reference. For a first run, the [README](../README.md) is enough.

- [Ways to run it](#ways-to-run-it)
- [Commands](#commands)
- [Options](#options)
- [Reports and formats](#reports-and-formats)
- [Accept a finding: .pqcignore](#accept-a-finding-pqcignore)
- [Compare with an earlier run: --baseline](#compare-with-an-earlier-run---baseline)
- [Use in CI](#use-in-ci)
- [Use as a library](#use-as-a-library)
- [How risk is rated](#how-risk-is-rated)
- [Limits](#limits)
- [Troubleshooting](#troubleshooting)

Every value below is a placeholder. Use your own domains, folders, files, profiles and regions.

## Ways to run it

| Way | Setup | Then run checks with |
|---|---|---|
| **Run once, no install** | [Node.js](https://nodejs.org) 22 or later | `npx pqc-readiness-check` |
| **Install the command** | `npm install -g pqc-readiness-check` | `pqc-check` |
| **Docker** (no Node.js needed) | [Docker](https://docs.docker.com/get-docker/) | `docker run --rm ghcr.io/genieincodebottle/pqc-readiness-check` |
| **From the source code** | `git clone https://github.com/genieincodebottle/pqc-readiness-check.git` | `node bin/pqc-check.js` |

Website, mail and database checks need Node.js built with OpenSSL 3.5 or later (`node -p process.versions.openssl`). Current Node.js 22 and 24 releases have it.

With Docker, mount the folder to scan at `/scan`; reports are written there too. The image has no cloud CLIs, so run `aws`, `azure`, `gcp` and `k8s` with npm instead.

```bash
docker run --rm -v "$PWD:/scan" ghcr.io/genieincodebottle/pqc-readiness-check code . --html
```

## Commands

| Command | Example | Before you run it |
|---|---|---|
| `hosts` | `pqc-check hosts your-domain.com api.your-domain.com:8443` | Nothing. Any site you can reach from your machine |
| `hosts` (mail, database) | `pqc-check hosts submission://mail.your-domain.com imap://mail.your-domain.com postgres://db.your-domain.com` | Nothing. Also `smtp://`, `pop3://`, `smtps://`, `imaps://`, `pop3s://`, `ldaps://` |
| `ssh` | `pqc-check ssh your-server.com your-server.com:2222` | Nothing. It reads the server's algorithm list and disconnects; no login |
| `jwks` | `pqc-check jwks login.your-domain.com` | An issuer URL (its OpenID discovery is followed) or a direct JWKS URL |
| `dnssec` | `pqc-check dnssec your-domain.com` | Nothing. Uses your system DNS resolver; `--resolver 1.1.1.1` to pick one |
| `code` | `pqc-check code ./src --exclude "test/fixtures/**"` | Your project folder. Dependency manifests and Dockerfiles are included |
| `nginx` | `pqc-check nginx nginx-T.txt --nginx-v nginx-V.txt` | On the server: `sudo nginx -T > nginx-T.txt` and `nginx -V 2> nginx-V.txt`, then copy both files |
| `apache` | `pqc-check apache httpd.conf ssl.conf --openssl 3.0.13` | Copy the config files. `httpd -V` or `openssl version` shows the OpenSSL version |
| `haproxy` | `pqc-check haproxy haproxy.cfg --openssl 3.5.1` | Copy `haproxy.cfg`. `haproxy -vv` shows the OpenSSL version |
| `envoy` | `pqc-check envoy envoy.yaml` | Copy the YAML or JSON config |
| `vpn` | `pqc-check vpn swanctl.conf wg0.conf client.ovpn` | Copy the configs, or pass a folder. Keys in them are never shown |
| `aws` | `pqc-check aws --profile your-readonly-profile --regions us-east-1,eu-west-1` | The [AWS CLI](https://aws.amazon.com/cli/), signed in. A read-only profile is enough |
| `k8s` (experimental) | `pqc-check k8s --context your-context` | `kubectl` signed in. The built-in `view` role is enough |
| `azure` (experimental) | `pqc-check azure --subscription your-subscription-id` | The [Azure CLI](https://learn.microsoft.com/cli/azure/install-azure-cli), `az login`, the Reader role (Key Vault Reader for key types). For Front Door, also `az extension add --name front-door` |
| `gcp` (experimental) | `pqc-check gcp --project your-project-id` | The [gcloud CLI](https://cloud.google.com/sdk/docs/install), `gcloud auth login`, the Viewer role |
| `all` | `pqc-check all --config pqc.config.json` | Copy the [example config](../examples/pqc.config.example.json). Paths in it are relative to the config file |

## Options

| Option | Purpose |
|---|---|
| `--out reports/pqc` | Report file name, without extension (default `pqc-report`) |
| `--html`, `--sarif`, `--cbom` | Extra report formats (see below) |
| `--summary <file>` | Append a short Markdown summary to a file, for CI job pages |
| `--json` | Print the JSON report instead of the summary |
| `--fail-on high` | Exit with code 2 on a finding at or above `low`, `medium`, `high` or `critical` |
| `--baseline old-report.json` | Compare with an earlier run (see below) |
| `--ignore-file <file>`, `--no-ignore` | Use another ignore file, or none (default: `./.pqcignore` if present) |
| `--shelf-life 10 --migration 3 --horizon 2035` | Mosca's rule inputs: years data must stay secret, years to migrate, planning horizon |
| `--exclude "a/**,*.spec.js"` | `code`: paths to skip |
| `--openssl 3.0.13` | `nginx`, `apache`, `haproxy`: the server's OpenSSL version |
| `--resolver 1.1.1.1` | `dnssec`: the DNS resolver to ask |
| `--profile`, `--region`, `--regions` | `aws` |
| `--context`, `--subscription`, `--project` | `k8s`, `azure`, `gcp` |
| `--timeout 10000`, `--concurrency 8` | Connection timeout (ms) and hosts probed at once |

Exit codes: 0 done, 1 error, 2 a finding at or above `--fail-on`. `pqc-check --help` prints this list.

## Reports and formats

Every run writes `pqc-report.md` for people and `pqc-report.json` for tools. See the [sample report](../examples/sample-report.md).

| Section | Tells you |
|---|---|
| Summary | Findings by severity |
| Mitigation plan | One item per problem, ordered by urgency, with **Now / Next / Planned** steps |
| Findings | Evidence, why it matters and what breaks it. Each has a stable fingerprint |
| Scenarios | What a quantum computer, a factoring break or a discrete-log break would expose, and whether recorded data is at risk |
| Inventory | Every endpoint, file, key and resource found |

| Option | File | Use it for |
|---|---|---|
| `--html` | `pqc-report.html` | One offline file with a severity filter and search; light and dark themes |
| `--sarif` | `pqc-report.sarif` | Code scanning in GitHub, GitLab or Azure DevOps (SARIF 2.1.0). Code findings point at the exact line |
| `--cbom` | `pqc-report.cdx.json` | A cryptographic bill of materials (CycloneDX 1.6): every algorithm, certificate and protocol seen, where, and whether it is quantum-safe |

Every rule, with its severity and fix, is in [RULES.md](RULES.md).

## Accept a finding: .pqcignore

Known, planned-for findings go in a `.pqcignore` file in the folder you run from. They move to a **Suppressed** section and no longer fail CI.

```bash
# rule id       target pattern (* any text)   optional expiry     # reason, shown in the report
CERT_RSA        legacy.your-domain.com:443    until=2027-06-30    # vendor appliance, replaced in Q2
CODE_WEAK_HASH  src/vendor/*                                      # third-party code
fp:55b0815aa6220c89                                               # one exact finding, by fingerprint
```

A typo in a rule id stops the run with the line number. After its `until=` date an entry stops applying, and entries that match nothing are listed in the report. Code findings are named by their path from the folder you run in (`src/vendor/md5.js`), so the same entry works on a laptop and in CI.

**In CI, protect the file.** `.pqcignore` is read from the code under review, so a pull request could add entries that hide its own findings. Make changes to it need review, for example with a `CODEOWNERS` line such as `/.pqcignore @your-security-team`, and check the report's **Suppressed** section in reviews.

## Compare with an earlier run: --baseline

Pass an earlier JSON report with `--baseline`. Each finding is marked **new** or unchanged, the report counts what was fixed, and `--fail-on` counts only new findings. Use a report from your main branch so pull requests fail only on problems they add.

## Use in CI

### GitHub Action

```yaml
# .github/workflows/pqc.yml
name: post-quantum readiness
on: [push, pull_request]
permissions:
  contents: read
  security-events: write   # to show findings under Security > Code scanning
jobs:
  pqc:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: genieincodebottle/pqc-readiness-check@v0
        with:
          command: code          # or hosts, ssh, nginx, all, ...
          targets: .             # folders, hosts or URLs for the command
          fail-on: high
          # baseline: pqc-baseline.json
```

Each run adds a summary to the job page, uploads findings to code scanning, and saves every report as an artifact. All inputs and outputs are in [action.yml](../action.yml).

### Other CI systems

Any runner with Node.js 22 or later, or Docker:

```bash
npx pqc-readiness-check code . --sarif --fail-on high --baseline pqc-baseline.json
```

GitLab reads SARIF in its security dashboards; Azure DevOps through the SARIF SAST Scans Tab extension.

## Use as a library

```js
import { runChecks, buildMarkdown, buildHtml, buildSarif, buildCbom } from 'pqc-readiness-check';

const report = await runChecks({
    hosts: ['your-domain.com'],
    code: ['./src'],
    mosca: { shelfLifeYears: 10, migrationYears: 3 },
    ignore: '# .pqcignore text, optional',
});
console.log(report.summary.worst, report.plan[0]?.title);
```

`runChecks` takes the same inputs as the config file (`hosts`, `ssh`, `jwks`, `dnssec`, `code`, `nginx`, `apache`, `haproxy`, `envoy`, `vpn`, `aws`, `k8s`, `azure`, `gcp`, `ignore`, `baseline`) and returns the report. It never writes files. Every scanner, the report builders, the risk engine and the rules are exported, with TypeScript types in [src/index.d.ts](../src/index.d.ts).

## How risk is rated

- **Key exchange first.** Recorded traffic can be decrypted later, so missing post-quantum key exchange outranks RSA signatures, which can only be forged once a break exists.
- **Mosca's rule.** If the years your data must stay secret plus the years your migration takes run past 2035, findings that expose recorded data move up one level.
- **Symmetric crypto is fine.** AES, SHA-256 and HMAC are not flagged for quantum risk; NIST keeps them approved.

## Limits

- It checks only what you point it at. For the hop between a CDN and your origin server, see [ORIGIN_PROBE.md](ORIGIN_PROBE.md).
- Code, dependency and config findings are pattern matches: review each one. It does not replace a security review.
- The Kubernetes, Azure and GCP scanners are experimental: tested against recorded CLI output, not yet against many real accounts.
- Envoy YAML is read as text (JSON is fully parsed). Pass every Apache or HAProxy file that holds TLS settings.

## Troubleshooting

| You see | Fix |
|---|---|
| `pqc-check` is not recognized | It is not installed. Use `npx pqc-readiness-check`, or run `npm install -g pqc-readiness-check` |
| PowerShell: running scripts is disabled | Run `pqc-check.cmd`, or use Command Prompt |
| `No matching version found` right after a release | npm is still processing it. Wait a few minutes, then use `npx --prefer-online` |
| `Host checks need Node built with OpenSSL 3.5 or later` | Install the current Node.js LTS from [nodejs.org](https://nodejs.org) |
| A host shows as unreachable | Check the spelling, and that the site opens in a browser on the same machine |
| `Ignore file: line N: unknown rule id` | Fix that line of `.pqcignore`; every id is in [RULES.md](RULES.md) |
| `--out ... would overwrite the --config file` | Choose a different `--out` name |
| `az login`: AADSTS50076, "you must use multi-factor authentication" | Sign in to that directory directly: `az login --tenant <tenant-id>` (add `--use-device-code` if the browser loops) |
| Azure: "Front Door: not checked" | Add the extension: `az extension add --name front-door`. The scanner never installs extensions itself |
| GitHub Action: code scanning upload fails | Add `security-events: write`. Private repositories also need code scanning enabled; reports are still saved as an artifact |

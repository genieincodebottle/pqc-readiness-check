# Changelog

All notable changes are listed here. Versions follow [semantic versioning](https://semver.org/): while below 1.0, a minor version may change the library API or report format.

## [0.2.1] - 2026-12-03

Found by running the GCP and Azure scanners against real accounts.

### Fixed

- **GCP: Cloud KMS keys could be missed.** When Cloud KMS was enabled but the KMS Inventory API was not, the key check was skipped. Keys are now listed by walking locations, key rings and keys with read-only calls, so no API has to be enabled.
- **GCP: disabled APIs are explained, not reported as errors.** The scanner reads which APIs a project has enabled: no Compute Engine API means no load balancers to check, and the report says so.
- **Azure: Front Door was skipped with a confusing error** on current Azure CLI versions, where its commands moved to the `front-door` extension. The report now says to run `az extension add --name front-door`.
- Cloud CLI errors are now one readable line, with the signed-in account removed.
- Usage guide: how to sign in when a directory requires multi-factor authentication.

### Security

- gcloud runs with prompts disabled and the Azure CLI with automatic extension installs disabled, so neither can enable an API or install anything during a scan.

## [0.2.0] - 2026-12-03

### Added

- **`hosts` speaks more protocols**: `smtp://`, `submission://`, `imap://` and `pop3://` with STARTTLS, `postgres://` (SSLRequest), and `smtps://`, `imaps://`, `pop3s://`, `ldaps://`. Each has its default port.
- **`ssh`**: reads the server's key-exchange and host-key lists without logging in. Flags missing post-quantum key exchange (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`), weak key exchange, and RSA, `ssh-rsa` (SHA-1) and DSA host keys.
- **`jwks`**: reads an OpenID or JWT issuer's public signing keys and reports RSA (and RSA under 2048 bits), elliptic-curve and post-quantum keys.
- **`dnssec`**: asks your resolver for a zone's DNSKEY records and reports RSA, short RSA, RSA with SHA-1, and elliptic-curve keys.
- **Dependencies and Dockerfiles** in `code`: classical-only and post-quantum crypto libraries in npm, PyPI, Go, Cargo, Maven, Gem and Composer manifests; Go 1.24+ (`crypto/mlkem`); Dockerfile base images whose OpenSSL cannot do ML-KEM.
- **`apache`, `haproxy`, `envoy`**: legacy protocols, RSA key-transport ciphers, key-exchange groups pinned without X25519MLKEM768, and OpenSSL older than 3.5.
- **`vpn`**: strongSwan (ML-KEM proposals, weak groups and hashes), WireGuard (pre-shared keys per peer), OpenVPN (`tls-crypt`, `tls-groups`, old TLS and ciphers). Key material is never copied into reports.
- **`k8s`, `azure`, `gcp`** (experimental): cert-manager key types and ingress-nginx TLS; Azure TLS minimums, Key Vault key and certificate types, PostgreSQL and MySQL TLS enforcement; GCP SSL policies and proxies, certificates, Cloud KMS algorithms and Cloud SQL TLS mode. Each wrapper refuses any non-read-only command before it reaches the CLI; Kubernetes Secrets are never read.
- `all` config keys and `runChecks` options for every new check; new exports and TypeScript types.
- **CI**: a **GitHub Action** (`uses: genieincodebottle/pqc-readiness-check@v0`) with a job summary, code-scanning upload and report artifact. **SARIF 2.1.0** output (`--sarif`), validated against the official schema; code findings point at the exact line.
- **CBOM**: a CycloneDX 1.6 cryptographic bill of materials (`--cbom`), validated against the official schema, listing every algorithm, certificate and protocol seen, where, and its NIST quantum security level.
- **HTML report** (`--html`): one offline file with a severity filter and search, light and dark themes.
- **Baseline and ignore file**: every finding has a stable fingerprint. `--baseline` marks findings new or unchanged and makes `--fail-on` count only new ones. `.pqcignore` accepts findings by rule, target pattern or fingerprint, with optional expiry dates and reasons.
- `--summary <file>` for CI job pages and pull-request comments.
- **Docker image** on ghcr.io (amd64 and arm64, non-root, with build provenance and an SBOM).
- [docs/RULES.md](docs/RULES.md), generated from the rules; CONTRIBUTING, code of conduct, issue templates, roadmap; OpenSSF Scorecard and CodeQL workflows; all workflow actions pinned to commits.
- New rules: `SSH_HOSTKEY_EC` and `DNSSEC_LEGACY_ALG` (DSA and GOST zone keys).

### Fixed

- A server that refuses TLS during STARTTLS is now reported as "TLS could not start", not "unreachable".
- A server that accepts only TLS 1.0 or 1.1 was reported as unreachable; it is now reported with its findings.
- `postgres://` targets crashed before the handshake.
- Report paths inside the current folder are printed short.

### Security

- JWKS: discovered `jwks_uri` links and redirects must be https and may not point at private or loopback addresses; responses are capped at 1 MB while streaming; credentials and query strings are removed from targets.
- Kubernetes, Azure and GCP: the read-only guards are now exact allow-lists of commands and flags (Secrets could previously be reached through flag ordering or resource lists).
- DNSSEC: replies must come from the resolver, match the query ID and be responses; stray datagrams are ignored. SERVFAIL and REFUSED are reported as errors, not as "unsigned".
- Errors never repeat credentials from a target URL; SSH banners are stripped of control characters.

## [0.1.1] - 2026-12-03

### Changed

- README: step-by-step install (check Node.js, choose `npx`, a global install or the source code), what each command needs before you run it, where reports are saved, and a troubleshooting table.

## [0.1.0] - 2026-12-03

First release.

### Added

- **CLI** `pqc-check` (also `pqc-readiness-check`) with `hosts`, `code`, `nginx`, `aws` and `all` commands. Markdown and JSON reports, `--fail-on` for CI.
- **Library API**: `runChecks()` plus every scanner, the risk engine and the report builders, with TypeScript types.
- **TLS endpoints**: hybrid X25519MLKEM768 support, RSA key transport, TLS 1.0/1.1, certificate key types including servers that hold both an ECDSA and an RSA certificate. IPv4, IPv6 and custom ports.
- **Source code**: RSA and ECC use, weak hashes and ciphers, legacy TLS settings, committed private keys and post-quantum algorithms in 12 languages plus Terraform, YAML, Dockerfiles and `.env` files. Long strings are redacted in reports; `.env` lines are never shown. `--exclude` globs.
- **nginx**: follows `include` directives from `nginx -T` output, works out the effective protocols, ciphers and key-exchange groups per server (http and stream), and checks the OpenSSL version for ML-KEM.
- **AWS** (read-only): CloudFront viewer policy and origins, ACM certificates of every key type, CloudFront signing keys, customer KMS keys, RDS instances and Aurora clusters, load balancer TLS policies, across several regions.
- **Risk engine**: quantum, factoring and discrete-log scenarios, harvest-now-decrypt-later exposure, Mosca's rule, and a mitigation plan ordered by urgency.

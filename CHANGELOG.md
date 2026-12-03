# Changelog

All notable changes are listed here. Versions follow [semantic versioning](https://semver.org/): while below 1.0, a minor version may change the library API or report format.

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

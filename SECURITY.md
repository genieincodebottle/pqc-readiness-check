# Security policy

## Reporting a vulnerability

Please report security problems privately, not in a public issue.

Use **[Report a vulnerability](https://github.com/genieincodebottle/pqc-readiness-check/security/advisories/new)** on GitHub. Include the version, what you ran, and what happened. You will get a reply within 7 days.

## Supported versions

Security fixes go into the latest release only.

## What counts as a security issue here

- The tool making a change anywhere (it must only read), or calling a non-read-only AWS operation.
- Secrets or private key material appearing in a report or on the console.
- Crafted input (a server response, source file or nginx config) that can run code, inject HTML into a report, or hang the tool.
- A check that reports an endpoint, file or resource as safe when it is not (a false negative).

Wrong severity levels and noisy code findings are bugs, not security issues. Please open a normal issue for those.

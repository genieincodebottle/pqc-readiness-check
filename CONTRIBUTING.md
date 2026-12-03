# Contributing

Thanks for helping. Bug reports, false positives, new checks and documentation fixes are all welcome.

## Ground rules

- **Read-only, always.** No check may change anything it scans. Cloud wrappers use an allow-list of read commands; a pull request that adds a write call will not be merged.
- **Zero runtime dependencies.** Use Node.js built-ins (`node:tls`, `node:crypto`, `node:net`, `fetch`).
- **No secrets in output.** Private keys, passwords and tokens must never reach a report, a note or the console.
- **Facts over guesses.** If a value cannot be known (a floating Docker tag, a default that depends on a version), say so in a note instead of reporting a finding.

## Set up

```bash
git clone https://github.com/genieincodebottle/pqc-readiness-check.git
cd pqc-readiness-check
node -v          # 22 or later
npm test         # no install step: there are no dependencies
```

## Add or change a rule

Rules are plain data in [src/rules.js](src/rules.js) and [src/rules-extra.js](src/rules-extra.js). Each has a title, the scenarios that break it, whether recorded data is exposed, a severity, an effort and Now / Next / Planned steps.

1. Add the rule.
2. Emit it from a scanner with `{ rule, target, source, evidence }`.
3. Run `npm run docs` to regenerate [docs/RULES.md](docs/RULES.md). The tests fail if you forget.
4. Add a test with an input that triggers it and one that must not.

## Add a scanner

1. Write `src/scan-<name>.js` that returns `{ findings, inventory, notes }`. Keep parsing pure (a function from text or bytes to results) so it can be tested without a network.
2. Wire it into `runChecks` ([src/run.js](src/run.js)): validate its input before any network call.
3. Add the CLI command in [src/cli.js](src/cli.js), the export in [src/index.js](src/index.js) and the types in [src/index.d.ts](src/index.d.ts). A test checks that exports and declarations match.
4. Test edge cases: empty input, malformed input, huge input, timeouts, and hostile values (control characters, HTML, credentials in URLs).

## Report a false positive

Open an issue with the **False positive** template. Include the finding id, the evidence line from the report and why it is wrong. Remove anything private first.

## Pull requests

- One topic per pull request, with a test.
- `npm test` must pass on Node 22 and 24 (CI runs both).
- Add a line to [CHANGELOG.md](CHANGELOG.md) under **Unreleased**.
- Plain English in messages and docs; no jargon where a plain word works.

## Security issues

Please do not open a public issue. See [SECURITY.md](SECURITY.md).

By contributing you agree that your work is released under the [MIT license](LICENSE) and that you follow the [code of conduct](CODE_OF_CONDUCT.md).

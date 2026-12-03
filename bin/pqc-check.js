#!/usr/bin/env node
// Launcher. The CLI lives in src/cli.js so tests can import it and npm's symlinked bins work everywhere.
import { main } from '../src/cli.js';

main()
    .then((code) => process.exit(code))
    .catch((e) => { process.stderr.write(`pqc-check: ${e.message}\n`); process.exit(1); });

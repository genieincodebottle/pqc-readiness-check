#!/usr/bin/env node
// Launcher. The CLI lives in src/cli.js so tests can import it and npm's symlinked bins work everywhere.
import { main } from '../src/cli.js';

// Exit only after stdout and stderr have flushed, so a large --json report piped to another
// program is never cut short (process.exit right after a write can truncate it on Windows).
const exit = (code) => process.stdout.write('', () => process.stderr.write('', () => process.exit(code)));

main()
    .then(exit)
    .catch((e) => { process.stderr.write(`pqc-check: ${e.message}\n`); exit(1); });

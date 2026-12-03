// Runs a cloud CLI (kubectl, az, gcloud) and parses its JSON output. Each scanner wraps this with
// an allow-list (checkArgs), so only the exact read-only commands it needs ever reach the CLI.
import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { win32 } from 'node:path'; // findOnPath is Windows logic: always use Windows path rules
import { cutAtAny } from './text.js';

const MAX_OUTPUT = 128 * 1024 * 1024;

// On Windows, az and gcloud are .cmd scripts, which only run through cmd.exe. Each argument is
// wrapped in double quotes. Inside quotes cmd.exe still interprets the quote itself, % (variable
// expansion) and, when delayed expansion is on, ! - so all three, and control characters, are
// refused. cmd.exe is also started with /v:off, and the .cmd script cannot turn ! back into
// syntax because ! never reaches it. Spaces, brackets, & | < > ^ and non-ASCII names are fine.
const CMD_UNSAFE = /["%!\x00-\x1f\x7f]/;

export function quoteForCmd(arg) {
    if (CMD_UNSAFE.test(arg)) throw new Error(`refusing an argument with a quote, %, ! or control character: ${JSON.stringify(arg)}`);
    // Backslashes right before the closing quote must be doubled, or the program reads \" as a
    // literal quote and merges this argument with the next one.
    const s = String(arg);
    let i = s.length;
    while (i > 0 && s[i - 1] === '\\') i--;
    return `"${s}${s.slice(i)}"`; // repeat the trailing backslashes once more
}

/**
 * Windows: the full path of a command, searched in the PATH folders only. The current folder is
 * never searched, so an "az.cmd" planted in a scanned checkout cannot run.
 */
export function findOnPath(bin, { pathVar = process.env.PATH || '', pathExt = process.env.PATHEXT || '.COM;.EXE;.BAT;.CMD', exists = existsSync } = {}) {
    const exts = pathExt.split(';').filter(Boolean).map((e) => e.toLowerCase());
    for (const dir of pathVar.split(';')) {
        const d = dir.trim().replace(/^"|"$/g, '');
        if (!d || !win32.isAbsolute(d)) continue;
        for (const ext of exts) { const p = win32.join(d, `${bin}${ext}`); if (exists(p)) return p; }
    }
    return null;
}

/**
 * Pure: how cmd.exe runs a .cmd/.bat script with arguments. /d skips AutoRun commands from the
 * registry, /v:off turns delayed (!var!) expansion off whatever the registry says, /s /c runs
 * the quoted line. Every part is quoted and validated by quoteForCmd.
 */
export function cmdInvocation(scriptPath, args, { systemRoot = process.env.SystemRoot || 'C:\\Windows' } = {}) {
    const line = [scriptPath, ...args].map(quoteForCmd).join(' ');
    return {
        file: win32.join(systemRoot, 'System32', 'cmd.exe'), // the system cmd.exe, not whatever %ComSpec% says
        argv: ['/d', '/v:off', '/s', '/c', `"${line}"`],
        opts: { windowsVerbatimArguments: true },
    };
}

/** How to start `bin` with `args`: on Windows a resolved path, and .cmd/.bat scripts through cmd.exe. */
function launchPlan(bin, args) {
    if (process.platform !== 'win32') return { file: bin, argv: args, opts: {} };
    const path = findOnPath(bin);
    if (!path) return null;
    if (!/\.(cmd|bat)$/i.test(path)) return { file: path, argv: args, opts: {} };
    return cmdInvocation(path, args);
}

/**
 * One readable line from a CLI's error output. Cloud CLIs print long multi-line errors that
 * include the signed-in account; reports get a short reason with email addresses removed.
 */
export function friendlyError(stderr, code) {
    // Cap first: the redaction patterns below must only ever see short text.
    const t = String(stderr ?? '').slice(0, 65536);
    if (/reason:\s*SERVICE_DISABLED/.test(t)) {
        const at = t.indexOf('serviceTitle:');
        const title = at >= 0 ? cutAtAny(t.slice(at + 13, at + 213), '\r\n').trim() : '';
        return `${title || 'the API'} is not enabled in this project`;
    }
    const lines = t.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    const line = (lines.find((l) => l.startsWith('ERROR:')) || lines.pop() || `exit code ${code}`).slice(0, 2000);
    return redact(line.replace(/^ERROR:\s*(\([^)]{0,200}\)\s*)?/, '')).slice(0, 300);
}

/** Remove what identifies the user or their machine: emails, local paths, GUIDs, AWS account ids. */
export function redact(s) {
    return String(s ?? '').slice(0, 4000)
        .replace(/[\w.+-]{1,64}@[\w-]{1,63}(\.[\w-]{1,63}){1,8}/g, '[account]')
        .replace(/\b[A-Za-z]:\\[^\s'"]*/g, '[path]')
        .replace(/(^|[\s'"(=])\/(home|Users|root|var\/folders)\/[^\s'"]*/g, '$1[path]')
        .replace(/\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b/g, '[id]')
        .replace(/\b\d{12}\b/g, '[account-id]');
}

// `windowsCmd` is accepted for compatibility; scripts are now detected from the resolved path.
export function runCli(bin, args, { json = true, timeoutMs = 120000, env = {} } = {}) {
    let plan;
    try { plan = launchPlan(bin, args); } catch (e) { return Promise.reject(e); }
    if (!plan) return Promise.reject(new Error(`${bin} CLI not found on PATH`));
    return new Promise((resolve, reject) => {
        let child;
        try { child = spawn(plan.file, plan.argv, { ...plan.opts, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, ...env } }); } catch (e) { return reject(new Error(`${bin}: ${e.message}`)); }
        const out = [], err = [];
        let size = 0, settled = false;
        const finish = (fn, v) => { if (settled) return; settled = true; clearTimeout(timer); fn(v); };
        // On timeout, end the whole process tree: on Windows killing cmd.exe alone leaves the CLI running.
        const killTree = () => {
            if (process.platform === 'win32' && child.pid) spawn('taskkill', ['/pid', String(child.pid), '/t', '/f'], { windowsHide: true, stdio: 'ignore' }).on('error', () => {});
            else child.kill('SIGKILL');
        };
        const timer = setTimeout(() => { killTree(); finish(reject, new Error(`${bin} timed out after ${Math.round(timeoutMs / 1000)} s`)); }, timeoutMs);
        child.stdout.on('data', (d) => { size += d.length; if (size > MAX_OUTPUT) { killTree(); finish(reject, new Error(`${bin} output larger than 128 MB`)); } else out.push(d); });
        child.stderr.on('data', (d) => { if (err.length < 256) err.push(d); });
        child.on('error', (e) => finish(reject, new Error(e.code === 'ENOENT' ? `${bin} CLI not found on PATH` : `${bin}: ${e.message}`)));
        child.on('close', (code) => {
            const stderr = Buffer.concat(err).toString('utf8');
            if (code !== 0) {
                if (/is not recognized as an internal or external command|command not found/i.test(stderr)) return finish(reject, new Error(`${bin} CLI not found on PATH`));
                return finish(reject, new Error(friendlyError(stderr, code)));
            }
            const stdout = Buffer.concat(out).toString('utf8').trim();
            if (!json) return finish(resolve, stdout);
            try { finish(resolve, stdout ? JSON.parse(stdout) : null); } catch (e) { finish(reject, new Error(`unreadable ${bin} output: ${e.message}`)); }
        });
    });
}

/** The command words before the first flag: ['keyvault','key','list','--vault-name','v'] -> ['keyvault','key','list']. */
export const commandWords = (args) => { const i = args.findIndex((a) => String(a).startsWith('-')); return i < 0 ? args : args.slice(0, i); };

/**
 * Allow-list check. `commands` holds the exact command words allowed ("keyvault key list");
 * after them only `flags` may appear: a flag with no value (true), or a flag followed by exactly
 * one value (false). Returns an error message, or null when the call is allowed.
 */
export function checkArgs(args, commands, flags = {}) {
    if (!Array.isArray(args) || !args.every((a) => typeof a === 'string')) return 'arguments must be strings';
    const words = commandWords(args);
    if (!commands.has(words.join(' '))) return `not an allowed read-only command: ${words.join(' ') || '(none)'}`;
    for (let i = words.length; i < args.length; i++) {
        const a = args[i];
        if (!Object.hasOwn(flags, a)) return `flag not allowed: ${a}`;
        if (flags[a] === false) {
            const v = args[i + 1];
            if (v === undefined || v.startsWith('-')) return `flag ${a} needs a value`;
            i += 1;
        }
    }
    return null;
}

/** Run fn over items, at most `limit` at a time. A failing item calls onError and the rest go on. */
export async function mapLimit(items, limit, fn, onError = () => {}) {
    const out = new Array(items.length);
    let i = 0;
    await Promise.all(Array.from({ length: Math.max(1, Math.min(limit, items.length)) }, async () => {
        while (i < items.length) {
            const k = i++;
            try { out[k] = await fn(items[k]); } catch (e) { onError(items[k], e); }
        }
    }));
    return out;
}

/** A section runner that records a note instead of throwing. */
export function sectionRunner(out, cloud) {
    return async (name, fn) => {
        try { await fn(); } catch (e) { out.notes.push(`${cloud} ${name}: skipped (${e.message})`); }
    };
}

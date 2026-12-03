// Runs a cloud CLI (kubectl, az, gcloud) and parses its JSON output. Each scanner wraps this with
// an allow-list (checkArgs), so only the exact read-only commands it needs ever reach the CLI.
import { spawn } from 'node:child_process';

const MAX_OUTPUT = 128 * 1024 * 1024;

// On Windows, az and gcloud are .cmd scripts, which only run through cmd.exe. Each argument is
// wrapped in double quotes; the only characters cmd.exe still interprets inside quotes are the
// quote itself and %, so those (and control characters) are refused. Spaces, brackets and
// non-ASCII resource names are fine.
const CMD_UNSAFE = /["%\x00-\x1f\x7f]/;

export function quoteForCmd(arg) {
    if (CMD_UNSAFE.test(arg)) throw new Error(`refusing an argument with a quote, % or control character: ${JSON.stringify(arg)}`);
    return `"${arg}"`;
}

/**
 * One readable line from a CLI's error output. Cloud CLIs print long multi-line errors that
 * include the signed-in account; reports get a short reason with email addresses removed.
 */
export function friendlyError(stderr, code) {
    const t = String(stderr ?? '');
    if (/reason:\s*SERVICE_DISABLED/.test(t)) return `${(/serviceTitle:\s*(.+)/.exec(t)?.[1] || 'the API').trim()} is not enabled in this project`;
    const lines = t.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    const line = lines.find((l) => /^ERROR:/.test(l)) || lines.pop() || `exit code ${code}`;
    return line.replace(/^ERROR:\s*(\([^)]*\)\s*)?/, '').replace(/[\w.+-]+@[\w-]+(\.[\w-]+)+/g, '[account]').slice(0, 300);
}

export function runCli(bin, args, { json = true, timeoutMs = 120000, windowsCmd = false, env = {} } = {}) {
    const shell = windowsCmd && process.platform === 'win32';
    let argv;
    try { argv = shell ? args.map(quoteForCmd) : args; } catch (e) { return Promise.reject(e); }
    return new Promise((resolve, reject) => {
        let child;
        try { child = spawn(bin, argv, { shell, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, ...env } }); } catch (e) { return reject(new Error(`${bin}: ${e.message}`)); }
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

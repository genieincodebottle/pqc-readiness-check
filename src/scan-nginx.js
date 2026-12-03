// nginx scanner. Input: the output of `sudo nginx -T` (every config file, separated by
// "# configuration file <path>:" lines) and optionally `nginx -V` output or an OpenSSL version.
// It follows `include` directives the way nginx does, so settings in an included file count in
// the block that includes them, then works out the EFFECTIVE ssl_protocols / ssl_ciphers /
// groups for every TLS server block (http and stream).

const NGINX_DEFAULT_CIPHERS = 'HIGH:!aNULL:!MD5';
const MAX_INCLUDE_DEPTH = 12;
import { globMatch } from './text.js';

function versionAtLeast(v, major, minor) {
    const [a, b] = String(v).split('.').map((n) => parseInt(n, 10));
    return a > major || (a === major && b >= minor);
}

export function opensslFromNginxV(text) {
    const running = /running with OpenSSL ([0-9][0-9.]*[a-z]?)/.exec(text || '');
    const built = /built with OpenSSL ([0-9][0-9.]*[a-z]?)/.exec(text || '');
    return (running || built)?.[1] || null;
}

/** Split `nginx -T` output into [{ path, content }]. Plain config text becomes one file. */
export function splitDump(text) {
    const files = [];
    let cur = null;
    for (const line of String(text ?? '').split(/\r?\n/)) {
        const m = /^# configuration file (.+?):\s*$/.exec(line);
        if (m) { cur = { path: m[1], content: [] }; files.push(cur); continue; }
        if (!cur) { cur = { path: '(input)', content: [] }; files.push(cur); }
        cur.content.push(line);
    }
    return files.map((f) => ({ path: f.path, content: f.content.join('\n') }));
}

/** Tokenize nginx config into statements: {t:'open',name,args} | {t:'close'} | {t:'dir',name,args}. */
export function tokenize(text) {
    const out = [];
    let words = [], word = '', i = 0;
    const s = String(text);
    const push = () => { if (word) { words.push(word); word = ''; } };
    while (i < s.length) {
        const c = s[i];
        if (c === '#') { while (i < s.length && s[i] !== '\n') i++; continue; }
        if (c === '"' || c === "'") {
            const q = c; i++;
            while (i < s.length && s[i] !== q) { if (s[i] === '\\' && i + 1 < s.length) { word += s[i + 1]; i += 2; continue; } word += s[i++]; }
            i++; continue;
        }
        if (c === '$' && s[i + 1] === '{') {
            const end = s.indexOf('}', i);
            if (end < 0) { word += s.slice(i); i = s.length; continue; } // unbalanced: take the rest, never loop
            word += s.slice(i, end + 1); i = end + 1; continue;
        }
        if (/\s/.test(c)) { push(); i++; continue; }
        if (c === '{') { push(); out.push({ t: 'open', name: words[0] || '', args: words.slice(1) }); words = []; i++; continue; }
        if (c === '}') { push(); if (words.length) out.push({ t: 'dir', name: words[0], args: words.slice(1) }); words = []; out.push({ t: 'close' }); i++; continue; }
        if (c === ';') { push(); if (words.length) out.push({ t: 'dir', name: words[0], args: words.slice(1) }); words = []; i++; continue; }
        word += c; i++;
    }
    push();
    if (words.length) out.push({ t: 'dir', name: words[0], args: words.slice(1) });
    return out;
}

// nginx include globs: * and ? stay within one path segment. Linear matcher, no regex from input.
const includeMatcher = (glob) => (path) => globMatch(glob, path, { slashStops: true });

// A crafted dump where every file includes many others would otherwise expand without practical
// limit. Every step (statement or include) costs one unit of a shared budget.
const MAX_EXPANSION_STEPS = 100_000;

/** Shared state for one dump: tokens and include matches are computed once, then reused. */
function expansionContext(files, prefix, notes) {
    const tokens = new Map(), matches = new Map();
    return {
        notes, left: MAX_EXPANSION_STEPS, warned: false,
        tokens: (f) => { if (!tokens.has(f.path)) tokens.set(f.path, tokenize(f.content)); return tokens.get(f.path); },
        matches: (arg) => {
            const pat = arg.startsWith('/') ? arg : `${prefix}${arg}`;
            if (!matches.has(pat)) { const m = includeMatcher(pat); matches.set(pat, files.filter((f) => m(f.path))); }
            return matches.get(pat);
        },
        hasFiles: files.length > 1,
    };
}

/** Append the statements of a file to `out`, with every resolvable include inlined in place. */
function expand(file, ctx, out, depth = 0, seen = new Set()) {
    if (depth > MAX_INCLUDE_DEPTH || seen.has(file.path)) return;
    const nextSeen = new Set(seen).add(file.path);
    for (const st of ctx.tokens(file)) {
        if (ctx.left-- <= 0) {
            if (!ctx.warned) { ctx.warned = true; ctx.notes.push(`include expansion stopped after ${MAX_EXPANSION_STEPS} steps; the rest of the dump was not checked.`); }
            return;
        }
        if (st.t === 'dir' && st.name === 'include' && st.args[0]) {
            const found = ctx.matches(st.args[0]);
            if (!found.length && ctx.hasFiles && !st.args[0].includes('*')) ctx.notes.push(`include ${st.args[0]} not found in the dump; its settings were not checked.`);
            for (const m of found) expand(m, ctx, out, depth + 1, nextSeen);
            continue;
        }
        out.push(st);
    }
}

/** Parse config text (a full `nginx -T` dump or one file) into http/stream settings and servers. */
export function parseNginx(text) {
    const files = splitDump(text);
    const notes = [];
    const main = files[0];
    // The folder of the main file ("/etc/nginx/nginx.conf" -> "/etc/nginx/"), found without a regex.
    const slash = main ? main.path.lastIndexOf('/') : -1;
    const prefix = main && main.path.startsWith('/') && slash > 0 ? main.path.slice(0, slash + 1) : '/etc/nginx/';
    // A full dump starts at the main file; files only reached by include are inlined there.
    const x = expansionContext(files, prefix, notes);
    const included = new Set();
    for (const f of files) for (const st of x.tokens(f)) {
        if (st.t === 'dir' && st.name === 'include' && st.args[0]) {
            for (const g of x.matches(st.args[0])) if (g !== f) included.add(g.path);
        }
    }
    const roots = files.filter((f) => !included.has(f.path));
    const stmts = [];
    for (const f of roots) { stmts.push({ t: 'file' }); expand(f, x, stmts); }

    const ctx = { http: {}, stream: {} };
    const servers = [];
    const stack = [];
    let current = null;
    for (const st of stmts) {
        if (st.t === 'file') { stack.length = 0; current = null; continue; }
        if (st.t === 'open') {
            stack.push(st.name);
            const parent = stack[stack.length - 2];
            if (st.name === 'server' && stack.filter((n) => n === 'server').length === 1 && ['http', 'stream', undefined].includes(parent)) {
                current = { context: parent === 'stream' ? 'stream' : 'http', names: [], listens: [], directives: {} };
                servers.push(current);
            }
            continue;
        }
        if (st.t === 'close') {
            const name = stack.pop();
            if (name === 'server' && !stack.includes('server')) current = null;
            continue;
        }
        const value = st.args.join(' ');
        const top = stack[stack.length - 1];
        if (top === 'http' || top === 'stream') ctx[top][st.name] = value;
        else if (top === undefined && st.name.startsWith('ssl_')) ctx.http[st.name] = value; // standalone included file
        else if (top === 'server' && current) {
            if (st.name === 'server_name') current.names.push(...st.args);
            else if (st.name === 'listen') current.listens.push(value);
            else if (st.name === 'ssl_conf_command' && /^(Groups|Curves)$/i.test(st.args[0] || '')) current.directives.ssl_groups = st.args.slice(1).join(' ');
            else current.directives[st.name] = value;
        }
        if ((top === 'http' || top === 'stream') && st.name === 'ssl_conf_command' && /^(Groups|Curves)$/i.test(st.args[0] || '')) ctx[top].ssl_groups = st.args.slice(1).join(' ');
    }
    return { http: ctx.http, stream: ctx.stream, servers, notes, files: files.map((f) => f.path) };
}

function rsaKxIn(ciphers) {
    const s = ciphers.replace(/['"]/g, '');
    if (/!k?RSA\b/.test(s)) return [];
    const tokens = s.split(/[:\s]+/).filter((t) => t && !/^[!+-]/.test(t) && !/^@/.test(t));
    return tokens.filter((t) => /^(HIGH|MEDIUM|ALL|DEFAULT|RSA|kRSA|AES\w*|CAMELLIA\w*|DES\w*|RC4\w*|SEED\w*|IDEA\w*)/.test(t) && !/ECDHE|DHE/.test(t));
}

export function scanNginx({ configText, nginxV = null, opensslVersion = null, label = 'nginx' } = {}) {
    if (typeof configText !== 'string' || !configText.trim()) throw new Error('scanNginx needs configText (the output of `nginx -T`).');
    const out = { findings: [], inventory: [], notes: [] };
    const parsed = parseNginx(configText);
    for (const n of parsed.notes) out.notes.push(`${label}: ${n}`);
    const tlsServers = parsed.servers.filter((s) => s.listens.some((l) => /(^|\s)ssl(\s|$)|(^|:)443(\s|$)/.test(l)) || s.directives.ssl === 'on');
    const add = (rule, target, evidence) => out.findings.push({ rule, target, source: 'nginx', evidence });

    if (!tlsServers.length) out.notes.push(`${label}: no TLS server blocks found (no "listen ... ssl" or port 443).`);

    for (const s of tlsServers) {
        const level = parsed[s.context];
        const target = `${label}: ${s.context === 'stream' ? 'stream ' : ''}server ${s.names.slice(0, 3).join(' ') || s.listens[0] || '(unnamed)'}`;
        const protoSrc = s.directives.ssl_protocols ? 'server' : level.ssl_protocols ? s.context : null;
        const protoValue = s.directives.ssl_protocols || level.ssl_protocols;
        if (!protoValue) {
            add('NGINX_LEGACY_PROTOCOLS', target, 'ssl_protocols is not set, so the nginx built-in default applies. That default has long included TLSv1 and TLSv1.1 (TLSv1.3 was added in 1.23.4). Set it explicitly.');
        }
        const protocols = protoValue ? protoValue.split(/\s+/) : ['(nginx default)'];
        const legacy = protocols.filter((p) => p === 'TLSv1' || p === 'TLSv1.1');
        if (legacy.length) add('NGINX_LEGACY_PROTOCOLS', target, `Effective ssl_protocols ${protocols.join(' ')} (set at ${protoSrc} level).`);

        const ciphersSrc = s.directives.ssl_ciphers ? 'server' : level.ssl_ciphers ? s.context : 'nginx default';
        const ciphers = s.directives.ssl_ciphers || level.ssl_ciphers || NGINX_DEFAULT_CIPHERS;
        const allowsTls12 = !protoValue || protocols.some((p) => p === 'TLSv1.2' || p === 'TLSv1.1' || p === 'TLSv1');
        const rsaKx = rsaKxIn(ciphers);
        if (rsaKx.length && allowsTls12) {
            add('NGINX_RSA_KX_CIPHERS', target, `ssl_ciphers "${ciphers}" (${ciphersSrc}) allows RSA key transport via ${rsaKx.slice(0, 4).join(', ')}. Confirm with: pqc-check hosts <host>`);
        }

        const groups = s.directives.ssl_groups || s.directives.ssl_ecdh_curve || level.ssl_groups || level.ssl_ecdh_curve || null;
        if (groups && groups !== 'auto' && !/X25519MLKEM768/i.test(groups)) add('NGINX_CURVE_PINNED', target, `Key-exchange groups pinned to ${groups}.`);

        out.inventory.push({ asset: target, kind: 'nginx-server', protocols: protocols.join(' '), protocolsFrom: protoSrc || 'nginx default', ciphers, ciphersFrom: ciphersSrc, groups: groups || '(OpenSSL default)' });
    }

    for (const c of ['http', 'stream']) {
        const v = parsed[c].ssl_protocols;
        const inScope = tlsServers.filter((s) => s.context === c);
        if (v && /\bTLSv1(\.1)?\b(?!\.[23])/.test(v) && inScope.length && inScope.every((s) => s.directives.ssl_protocols)) {
            out.notes.push(`${label}: the ${c}-level ssl_protocols "${v}" allows TLS 1.0/1.1, but every TLS server block overrides it, so it applies to nothing today. Tidy it so a future server block cannot inherit it.`);
        }
    }

    const ossl = opensslVersion || opensslFromNginxV(nginxV);
    if (!ossl) out.notes.push(`${label}: OpenSSL version unknown. Pass the output of \`nginx -V\` to check ML-KEM support.`);
    else if (!versionAtLeast(ossl, 3, 5)) add('NGINX_OPENSSL_NO_MLKEM', `${label}: OpenSSL ${ossl}`, `nginx uses OpenSSL ${ossl}; ML-KEM needs 3.5 or later.`);
    else out.notes.push(`${label}: OpenSSL ${ossl} supports ML-KEM; X25519MLKEM768 is on by default unless a groups or ssl_ecdh_curve setting overrides it.`);
    return out;
}

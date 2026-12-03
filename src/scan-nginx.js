// nginx scanner. Input: the output of `sudo nginx -T` (full config with includes) and,
// optionally, `nginx -V` output or an OpenSSL version string. Works out the EFFECTIVE
// ssl_protocols / ssl_ciphers / ssl_ecdh_curve for every TLS server block.

const NGINX_DEFAULT_PROTOCOLS = ['TLSv1', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3'];
const NGINX_DEFAULT_CIPHERS = 'HIGH:!aNULL:!MD5';

function versionAtLeast(v, major, minor) {
    const [a, b] = String(v).split('.').map((n) => parseInt(n, 10));
    return a > major || (a === major && b >= minor);
}

export function opensslFromNginxV(text) {
    const running = /running with OpenSSL ([0-9][0-9.]*[a-z]?)/.exec(text || '');
    const built = /built with OpenSSL ([0-9][0-9.]*[a-z]?)/.exec(text || '');
    return (running || built)?.[1] || null;
}

/** Parse config text into http-level directives and server blocks. */
export function parseNginx(text) {
    const http = {};
    const servers = [];
    const stack = [];
    let current = null;
    // `nginx -T` prints every included file separately, so a server block from sites-enabled
    // appears at the TOP level of its own file, not inside http {}. Each file starts at depth 0,
    // and top-level server blocks / ssl_* directives in included files belong to http.
    for (const raw of String(text).split(/\r?\n/)) {
        if (/^# configuration file /.test(raw)) { stack.length = 0; current = null; continue; }
        const line = raw.replace(/#.*$/, '').trim();
        if (!line) continue;
        // Put every `{`, `}` and `;` at a line end so `server {`, `}` and two directives on one
        // line all parse. A part ending in `{` keeps its block name in front of the brace.
        const parts = line.replace(/\{/g, ' {\n').replace(/\}/g, '\n}\n').replace(/;/g, ';\n').split('\n');
        for (const part of parts.map((s) => s.trim()).filter(Boolean)) {
            if (part.endsWith('{')) {
                const name = part.replace('{', '').trim().split(/\s+/)[0] || '';
                stack.push(name);
                const parent = stack[stack.length - 2];
                if (name === 'server' && stack.filter((n) => n === 'server').length === 1 && (parent === 'http' || parent === undefined)) {
                    current = { names: [], listens: [], directives: {} };
                    servers.push(current);
                }
                continue;
            }
            if (part === '}') {
                const name = stack.pop();
                if (name === 'server' && current && !stack.includes('server')) current = null;
                continue;
            }
            const m = /^([a-z_]+)\s+(.*?);?$/.exec(part);
            if (!m) continue;
            const [, key, value] = m;
            const ctx = stack[stack.length - 1];
            if (ctx === 'http' || (ctx === undefined && key.startsWith('ssl_'))) http[key] = value.replace(/;$/, '').trim();
            else if (ctx === 'server' && current) {
                if (key === 'server_name') current.names.push(...value.replace(/;$/, '').trim().split(/\s+/));
                else if (key === 'listen') current.listens.push(value.replace(/;$/, '').trim());
                else current.directives[key] = value.replace(/;$/, '').trim();
            }
        }
    }
    return { http, servers };
}

function rsaKxIn(ciphers) {
    const s = ciphers.replace(/['"]/g, '');
    if (/!k?RSA\b/.test(s)) return [];
    const tokens = s.split(/[:\s]+/).filter((t) => t && !/^[!+-]/.test(t));
    return tokens.filter((t) => /^(HIGH|MEDIUM|ALL|DEFAULT|RSA|kRSA|AES\w*|CAMELLIA\w*|DES\w*|RC4\w*|SEED\w*|IDEA\w*)/.test(t) && !/ECDHE|DHE/.test(t));
}

export function scanNginx({ configText, nginxV = null, opensslVersion = null, label = 'nginx' }) {
    const out = { findings: [], inventory: [], notes: [] };
    const { http, servers } = parseNginx(configText);
    const tlsServers = servers.filter((s) => s.listens.some((l) => /\bssl\b|\b443\b/.test(l)));
    const add = (rule, target, evidence) => out.findings.push({ rule, target, source: 'nginx', evidence });

    if (!tlsServers.length) out.notes.push(`${label}: no TLS server blocks found (no listen ... ssl / 443).`);

    for (const s of tlsServers) {
        const target = `${label}: server ${s.names.slice(0, 3).join(' ') || '(no server_name)'}`;
        const protoSrc = s.directives.ssl_protocols ? 'server' : http.ssl_protocols ? 'http' : 'nginx default';
        const protocols = (s.directives.ssl_protocols || http.ssl_protocols || NGINX_DEFAULT_PROTOCOLS.join(' ')).split(/\s+/);
        const legacy = protocols.filter((p) => p === 'TLSv1' || p === 'TLSv1.1');
        if (legacy.length) add('NGINX_LEGACY_PROTOCOLS', target, `Effective ssl_protocols ${protocols.join(' ')} (set at ${protoSrc} level).`);

        const ciphersSrc = s.directives.ssl_ciphers ? 'server' : http.ssl_ciphers ? 'http' : 'nginx default';
        const ciphers = s.directives.ssl_ciphers || http.ssl_ciphers || NGINX_DEFAULT_CIPHERS;
        const rsaKx = rsaKxIn(ciphers);
        if (rsaKx.length && protocols.includes('TLSv1.2')) {
            add('NGINX_RSA_KX_CIPHERS', target, `ssl_ciphers "${ciphers}" (${ciphersSrc}) allows RSA key transport via ${rsaKx.slice(0, 4).join(', ')}. Confirm with: pqc-check hosts <host>`);
        }

        const curve = s.directives.ssl_ecdh_curve || http.ssl_ecdh_curve || null;
        if (curve && curve !== 'auto' && !/X25519MLKEM768/i.test(curve)) add('NGINX_CURVE_PINNED', target, `ssl_ecdh_curve ${curve}.`);

        out.inventory.push({ asset: target, kind: 'nginx-server', protocols, protocolsFrom: protoSrc, ciphers, ciphersFrom: ciphersSrc, ecdhCurve: curve || '(OpenSSL default)' });
    }

    if (http.ssl_protocols && /\bTLSv1(\.1)?\b(?!\.[23])/.test(http.ssl_protocols) && tlsServers.every((s) => s.directives.ssl_protocols)) {
        out.notes.push(`${label}: the http-level ssl_protocols "${http.ssl_protocols}" allows TLS 1.0/1.1, but every TLS server block overrides it, so it applies to nothing today. Tidy it so a future server block cannot inherit it.`);
    }

    const ossl = opensslVersion || opensslFromNginxV(nginxV);
    if (!ossl) out.notes.push(`${label}: OpenSSL version unknown. Pass --nginx-v with the output of \`nginx -V\` to check ML-KEM support.`);
    else if (!versionAtLeast(ossl, 3, 5)) add('NGINX_OPENSSL_NO_MLKEM', `${label}: OpenSSL ${ossl}`, `nginx uses OpenSSL ${ossl}; ML-KEM needs 3.5 or later.`);
    else out.notes.push(`${label}: OpenSSL ${ossl} supports ML-KEM; X25519MLKEM768 is on by default unless ssl_ecdh_curve overrides it.`);
    return out;
}

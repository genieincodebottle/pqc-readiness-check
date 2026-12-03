// Apache, HAProxy and Envoy TLS configuration scanners. Same questions as the nginx scanner:
// legacy TLS versions, RSA key-transport cipher suites, and key-exchange groups pinned without
// X25519MLKEM768. Input is configuration text; nothing is executed.

import { stripHashComment } from './text.js';

const LEGACY = new Set(['SSLv3', 'TLSv1', 'TLSv1.1', 'TLSv1.0']);

/** Cipher strings (OpenSSL syntax) that allow RSA key transport. Shared with nginx logic. */
export function rsaKxSuites(ciphers) {
    const s = String(ciphers || '').replace(/['"]/g, '');
    // "!kRSA", "!RSA" and "-kRSA" all remove RSA key transport.
    if (/(^|[:\s,])[!-]k?RSA\b/.test(s)) return [];
    return s.split(/[:\s,]+/).filter((t) => t && !/^[!+\-@]/.test(t))
        .filter((t) => /^(HIGH|MEDIUM|ALL|DEFAULT|RSA|kRSA|AES\w*|CAMELLIA\w*|DES\w*|RC4\w*|SEED\w*|IDEA\w*)$/i.test(t) || (/^(AES|CAMELLIA|DES|RC4|SEED|IDEA)/i.test(t) && !/ECDHE|DHE/i.test(t)))
        .filter((t) => !/ECDHE|DHE/i.test(t));
}

const groupsPinned = (list) => Boolean(list) && !/X25519MLKEM768/i.test(list) && !/^auto$/i.test(list.trim());

/** "3.0.13", "OpenSSL 3.5.0 8 Apr 2025", "openssl-3.2.1" -> "3.0.13" / "3.5.0" / "3.2.1"; nonsense -> null. */
export function parseOpensslVersion(v) {
    // Version strings are short; the cap keeps the search linear on hostile input.
    const m = /(\d{1,4})\.(\d{1,4})(?:\.(\d{1,4}))?/.exec(String(v ?? '').slice(0, 200));
    return m ? m[0] : null;
}

function opensslCheck(out, label, opensslVersion) {
    if (!opensslVersion) { out.notes.push(`${label}: OpenSSL version unknown. Pass it with --openssl to check ML-KEM support.`); return; }
    const v = parseOpensslVersion(opensslVersion);
    if (!v) { out.notes.push(`${label}: could not read an OpenSSL version from "${String(opensslVersion).slice(0, 60)}"; pass it like 3.0.13.`); return; }
    const [a, b] = v.split('.').map(Number);
    if (a < 3 || (a === 3 && b < 5)) out.findings.push({ rule: 'WEB_TLS_LIB_NO_MLKEM', target: `${label}: OpenSSL ${v}`, source: 'config', evidence: `Built with OpenSSL ${v}; ML-KEM needs 3.5 or later.` });
}

// ---------------------------------------------------------------- Apache httpd

/** Evaluate an SSLProtocol value into the set of enabled versions (Apache semantics). */
export function apacheProtocols(value) {
    const ALL = ['TLSv1', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3'];
    let set = new Set();
    for (const raw of String(value).split(/\s+/).filter(Boolean)) {
        const op = /^[+-]/.test(raw) ? raw[0] : '';
        const name = raw.replace(/^[+-]/, '');
        const items = /^all$/i.test(name) ? ALL : [name.replace(/^tlsv/i, 'TLSv').replace(/^sslv/i, 'SSLv')];
        if (op === '-') items.forEach((i) => set.delete(i));
        else if (op === '+') items.forEach((i) => set.add(i));
        else { set = new Set(items); }
    }
    return [...set];
}

export function scanApache({ configText, opensslVersion = null, label = 'apache' } = {}) {
    if (typeof configText !== 'string' || !configText.trim()) throw new Error('scanApache needs configText (your Apache config files, concatenated).');
    const out = { findings: [], inventory: [], notes: [] };
    const global = {};
    const vhosts = [];
    let vh = null;
    // A trailing backslash continues a directive on the next line.
    const joined = configText.replace(/^﻿/, '').replace(/\\\r?\n\s*/g, ' ');
    for (const raw of joined.split(/\r?\n/)) {
        const line = raw.trim();
        if (!line || line[0] === '#') continue;
        // Plain string handling, no backtracking regex: config text may be hostile.
        if (/^<virtualhost\s/i.test(line)) {
            const close = line.indexOf('>');
            vh = { addr: (close > 0 ? line.slice(12, close) : line.slice(12)).trim(), names: [], d: {} };
            vhosts.push(vh); continue;
        }
        if (/^<\/virtualhost>/i.test(line)) { vh = null; continue; }
        const word = /^\w+/.exec(line);
        if (!word || !/\s/.test(line[word[0].length] || '')) continue;
        const key = word[0].toLowerCase(), value = line.slice(word[0].length).trim();
        const target = vh ? vh.d : global;
        if (key === 'servername' && vh) vh.names.push(value);
        else if (key === 'sslopensslconfcmd' && /^(Groups|Curves)\s/i.test(value)) target.groups = value.replace(/^\S+\s+/, '');
        else if (key === 'sslciphersuite') { if (!/^TLSv1\.3\s/i.test(value)) target.ciphers = value.replace(/^SSL\s+/i, ''); }
        else if (['sslprotocol', 'sslengine'].includes(key)) target[key] = value;
    }
    const tls = vhosts.filter((v) => /^on$/i.test(v.d.sslengine || global.sslengine || ''));
    if (!tls.length) out.notes.push(`${label}: no virtual host with "SSLEngine on" found.`);
    for (const v of tls) {
        const target = `${label}: vhost ${v.names[0] || v.addr}`;
        const protoValue = v.d.sslprotocol || global.sslprotocol;
        const protocols = apacheProtocols(protoValue || 'all -SSLv3');
        const legacy = protocols.filter((p) => LEGACY.has(p));
        if (legacy.length) out.findings.push({ rule: 'WEB_LEGACY_PROTOCOLS', target, source: 'config', evidence: protoValue ? `SSLProtocol ${protoValue} enables ${legacy.join(', ')}.` : 'SSLProtocol is not set; the Apache default "all -SSLv3" enables TLSv1 and TLSv1.1.' });
        const ciphers = v.d.ciphers || global.ciphers || 'DEFAULT';
        const rsa = rsaKxSuites(ciphers);
        if (rsa.length && protocols.some((p) => p !== 'TLSv1.3')) out.findings.push({ rule: 'WEB_RSA_KX_CIPHERS', target, source: 'config', evidence: `SSLCipherSuite "${ciphers}"${v.d.ciphers || global.ciphers ? '' : ' (OpenSSL default)'} allows RSA key transport via ${rsa.slice(0, 4).join(', ')}.` });
        const groups = v.d.groups || global.groups;
        if (groupsPinned(groups)) out.findings.push({ rule: 'WEB_GROUPS_PINNED', target, source: 'config', evidence: `SSLOpenSSLConfCmd groups ${groups}.` });
        out.inventory.push({ asset: target, kind: 'apache-vhost', protocols: protocols.join(' '), ciphers, groups: groups || '(OpenSSL default)' });
    }
    opensslCheck(out, label, opensslVersion);
    return out;
}

// ---------------------------------------------------------------- HAProxy

export function scanHaproxy({ configText, opensslVersion = null, label = 'haproxy' } = {}) {
    if (typeof configText !== 'string' || !configText.trim()) throw new Error('scanHaproxy needs configText (haproxy.cfg).');
    const out = { findings: [], inventory: [], notes: [] };
    const global = {};
    const binds = [];
    let section = null, name = '';
    for (const raw of configText.split(/\r?\n/)) {
        const line = stripHashComment(raw).trim();
        if (!line) continue;
        const sec = /^(global|defaults|frontend|backend|listen)\b\s*(\S*)/i.exec(line);
        if (sec) { section = sec[1].toLowerCase(); name = sec[2] || section; continue; }
        if (section === 'global') {
            const m = /^ssl-default-bind-(options|ciphers|curves)\s/i.exec(line);
            if (m) global[m[1].toLowerCase()] = line.slice(m[0].length).trim();
        } else if ((section === 'frontend' || section === 'listen') && /^bind\s/i.test(line) && /\sssl(\s|$)/i.test(line)) {
            binds.push({ where: `${section} ${name}`, line });
        }
    }
    if (!binds.length) out.notes.push(`${label}: no "bind ... ssl" lines found.`);
    const opt = (s, k) => { const m = new RegExp(`(?:^|\\s)${k}\\s+(\\S+)`, 'i').exec(s || ''); return m ? m[1] : null; };
    for (const b of binds) {
        const target = `${label}: ${b.where} ${b.line.split(/\s+/)[1] || ''}`.trim();
        const minVer = opt(b.line, 'ssl-min-ver') || opt(global.options, 'ssl-min-ver');
        const noOld = (s) => /\b(no-tlsv10|no-tlsv11|force-tlsv12|force-tlsv13)\b/i.test(s || '');
        if (minVer && /^(SSLv3|TLSv1\.0|TLSv1\.1)$/i.test(minVer)) out.findings.push({ rule: 'WEB_LEGACY_PROTOCOLS', target, source: 'config', evidence: `ssl-min-ver ${minVer}.` });
        else if (!minVer && !noOld(b.line) && !noOld(global.options)) out.notes.push(`${target}: no ssl-min-ver set; HAProxy 2.2 and later default to TLS 1.2. Set "ssl-min-ver TLSv1.2" to make it explicit.`);
        const ciphers = opt(b.line, 'ciphers') || global.ciphers;
        const rsa = rsaKxSuites(ciphers || 'DEFAULT');
        if (rsa.length && !/^TLSv1\.3$/i.test(minVer || '')) out.findings.push({ rule: 'WEB_RSA_KX_CIPHERS', target, source: 'config', evidence: `ciphers "${ciphers || '(OpenSSL default)'}" allow RSA key transport via ${rsa.slice(0, 4).join(', ')}.` });
        const curves = opt(b.line, 'curves') || global.curves;
        if (groupsPinned(curves)) out.findings.push({ rule: 'WEB_GROUPS_PINNED', target, source: 'config', evidence: `curves ${curves}.` });
        out.inventory.push({ asset: target, kind: 'haproxy-bind', minVersion: minVer || '(default)', ciphers: ciphers || '(OpenSSL default)', curves: curves || '(OpenSSL default)' });
    }
    opensslCheck(out, label, opensslVersion);
    return out;
}

// ---------------------------------------------------------------- Envoy (YAML or JSON, text-based)

export function scanEnvoy({ configText, label = 'envoy' } = {}) {
    if (typeof configText !== 'string' || !configText.trim()) throw new Error('scanEnvoy needs configText (Envoy YAML or JSON).');
    const out = { findings: [], inventory: [], notes: [] };
    const text = configText.replace(/^﻿/, '');
    // JSON (including minified, one-line JSON) is parsed properly and walked.
    let json;
    try { json = JSON.parse(text); } catch { json = undefined; }
    if (json && typeof json === 'object') return scanEnvoyJson(json, label, out);
    // YAML: drop comments (a "#" at the start or after whitespace) before reading keys.
    const lines = text.split(/\r?\n/).map(stripHashComment);
    let tlsContexts = 0;
    const listAfter = (i) => {
        // Values of a YAML list (- item) or JSON array starting at line i.
        const items = [];
        const open = lines[i].indexOf('['), close = lines[i].lastIndexOf(']');
        if (open >= 0 && close > open) return lines[i].slice(open + 1, close).split(',').map((s) => s.replace(/["'\s]/g, '')).filter(Boolean);
        for (let j = i + 1; j < lines.length; j++) {
            const m = /^\s*-\s*["']?([^"'#\s]+)["']?/.exec(lines[j]) || /^\s*["']([^"']+)["'],?\s*$/.exec(lines[j]);
            if (m) items.push(m[1]); else if (lines[j].trim() && !/^\s*\[/.test(lines[j])) break;
        }
        return items;
    };
    lines.forEach((l, i) => {
        const at = `${label}: line ${i + 1}`;
        if (/["']?(common_tls_context|tls_params)["']?\s*:/.test(l)) tlsContexts += 1;
        const min = /["']?tls_minimum_protocol_version["']?\s*:\s*["']?(\w+)/.exec(l);
        if (min && /^TLSv1_[01]$/.test(min[1])) out.findings.push({ rule: 'WEB_LEGACY_PROTOCOLS', target: at, source: 'config', evidence: `tls_minimum_protocol_version ${min[1]}.` });
        if (/["']?cipher_suites["']?\s*:/.test(l)) {
            const suites = listAfter(i);
            const rsa = rsaKxSuites(suites.join(':'));
            if (rsa.length) out.findings.push({ rule: 'WEB_RSA_KX_CIPHERS', target: at, source: 'config', evidence: `cipher_suites include ${rsa.slice(0, 4).join(', ')}.` });
        }
        if (/["']?ecdh_curves["']?\s*:/.test(l)) {
            const curves = listAfter(i).join(':');
            if (groupsPinned(curves)) out.findings.push({ rule: 'WEB_GROUPS_PINNED', target: at, source: 'config', evidence: `ecdh_curves ${curves}.` });
        }
    });
    if (!tlsContexts) out.notes.push(`${label}: no TLS context (common_tls_context or tls_params) found.`);
    else out.notes.push(`${label}: ${tlsContexts} TLS setting block(s) checked. Envoy uses BoringSSL, which supports X25519MLKEM768 in recent releases; unset ecdh_curves keeps the library default.`);
    out.inventory.push({ asset: label, kind: 'envoy-config', tlsBlocks: tlsContexts });
    return out;
}

function scanEnvoyJson(root, label, out) {
    let tlsContexts = 0;
    const seen = new Set();
    const walk = (node, path) => {
        if (!node || typeof node !== 'object' || seen.has(node)) return;
        seen.add(node);
        if (Array.isArray(node)) { node.forEach((v, i) => walk(v, `${path}[${i}]`)); return; }
        for (const [k, v] of Object.entries(node)) {
            const at = `${label}: ${path ? `${path}.` : ''}${k}`;
            if (k === 'common_tls_context' || k === 'tls_params') tlsContexts += 1;
            if (k === 'tls_minimum_protocol_version' && /^TLSv1_[01]$/.test(String(v))) out.findings.push({ rule: 'WEB_LEGACY_PROTOCOLS', target: at, source: 'config', evidence: `tls_minimum_protocol_version ${v}.` });
            if (k === 'cipher_suites' && Array.isArray(v)) {
                const rsa = rsaKxSuites(v.map(String).join(':'));
                if (rsa.length) out.findings.push({ rule: 'WEB_RSA_KX_CIPHERS', target: at, source: 'config', evidence: `cipher_suites include ${rsa.slice(0, 4).join(', ')}.` });
            }
            if (k === 'ecdh_curves' && Array.isArray(v)) {
                const curves = v.map(String).join(':');
                if (groupsPinned(curves)) out.findings.push({ rule: 'WEB_GROUPS_PINNED', target: at, source: 'config', evidence: `ecdh_curves ${curves}.` });
            }
            walk(v, path ? `${path}.${k}` : k);
        }
    };
    walk(root, '');
    if (!tlsContexts) out.notes.push(`${label}: no TLS context (common_tls_context or tls_params) found.`);
    else out.notes.push(`${label}: ${tlsContexts} TLS setting block(s) checked. Envoy uses BoringSSL, which supports X25519MLKEM768 in recent releases; unset ecdh_curves keeps the library default.`);
    out.inventory.push({ asset: label, kind: 'envoy-config', tlsBlocks: tlsContexts });
    return out;
}

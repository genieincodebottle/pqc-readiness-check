// VPN configuration scanner: strongSwan (swanctl.conf, ipsec.conf), WireGuard and OpenVPN.
// Reads configuration text only. Key material (PrivateKey, PresharedKey, inline <key> blocks)
// is never copied into findings or the inventory.
import { readFileSync, statSync, readdirSync } from 'node:fs';
import { join, basename } from 'node:path';
import { cutAt, keyValue } from './text.js';

const PQ_IKE = /\b(ke[1-7]_)?(mlkem(512|768|1024)|kyber\d*|frodo\w*|hqc\w*|bike\w*)\b/i;
// Matched against one dash-separated token of a proposal ("aes128-sha1_160-modp1024!").
// strongSwan spells some integrity algorithms with a suffix: sha1_160, md5_128.
const WEAK_IKE = /^(ke[1-7]_)?(modp(768|1024|1536)|3des|des|md5(_\d+)?|sha1(_\d+)?|hmac_?md5\w*|hmac_?sha1\w*|ecp192)!?$/i;

/** Guess the VPN config type from its text and file name. Returns 'strongswan' | 'wireguard' | 'openvpn' | null. */
export function vpnKind(text, name = '') {
    // Line by line on trimmed lines: a multi-line /^\s*.../m search is quadratic on blank lines.
    const lines = String(text ?? '').split('\n').map((l) => l.trim());
    const any = (re) => lines.some((l) => re.test(l));
    if (any(/^\[Interface\]/) && any(/^PrivateKey\s*=/)) return 'wireguard';
    if (/\.ovpn$/i.test(name) || any(/^(client|remote\s+\S|dev\s+tun|dev\s+tap|tls-(client|server|crypt|auth|version-min|groups))\b/)) return 'openvpn';
    if (any(/^(proposals|esp_proposals|ike|esp)\s*=/) || any(/^conn\s+\S/) || any(/^connections\s*\{/)) return 'strongswan';
    return null;
}

function scanStrongswan(text, label) {
    const out = { findings: [], inventory: [], notes: [] };
    const props = [];
    text.split(/\r?\n/).forEach((raw, i) => {
        const kv = keyValue(cutAt(raw, '#'), /^\s*(proposals|esp_proposals|ike|esp)\s*=/);
        if (kv && kv.value) props.push({ key: kv.m[1], value: kv.value, line: i + 1 });
    });
    const ikeProps = props.filter((p) => p.key === 'proposals' || p.key === 'ike');
    if (!ikeProps.length) out.findings.push({ rule: 'VPN_NO_PQ_KEX', target: label, source: 'config', evidence: 'No IKE proposals configured, so the strongSwan defaults apply, and they are classical.' });
    for (const p of props) {
        const weak = p.value.split(/[,\s]+/).flatMap((s) => s.split('-')).filter((t) => WEAK_IKE.test(t));
        if (weak.length) out.findings.push({ rule: 'VPN_WEAK_CRYPTO', target: `${label}:${p.line}`, source: 'config', evidence: `${p.key} = ${p.value} (weak: ${[...new Set(weak)].join(', ')}).` });
    }
    for (const p of ikeProps) {
        const rule = PQ_IKE.test(p.value) ? 'VPN_PQ_OK' : 'VPN_NO_PQ_KEX';
        out.findings.push({ rule, target: `${label}:${p.line}`, source: 'config', evidence: `${p.key} = ${p.value}` });
    }
    out.inventory.push({ asset: label, kind: 'strongswan', proposals: props.map((p) => `${p.key}=${p.value}`).join('; ') || '(defaults)', postQuantum: ikeProps.some((p) => PQ_IKE.test(p.value)) });
    return out;
}

function scanWireguard(text, label) {
    const out = { findings: [], inventory: [], notes: [] };
    const peers = [];
    let cur = null;
    text.split(/\r?\n/).forEach((raw, i) => {
        const line = cutAt(raw, '#').trim();
        if (/^\[Peer\]$/i.test(line)) { cur = { line: i + 1, psk: false, name: '' }; peers.push(cur); return; }
        if (/^\[/.test(line)) { cur = null; return; }
        if (!cur) return;
        if (/^PresharedKey\s*=\s*\S+/i.test(line)) cur.psk = true;
        const ep = /^Endpoint\s*=\s*(\S+)/i.exec(line);
        if (ep) cur.name = ep[1];
        const pk = /^PublicKey\s*=\s*(\S{8})/i.exec(line);
        if (pk && !cur.name) cur.name = `key ${pk[1]}...`;
    });
    if (!peers.length) out.notes.push(`${label}: WireGuard config with no [Peer] sections.`);
    for (const p of peers) {
        const target = `${label}: peer ${p.name || `at line ${p.line}`}`;
        out.findings.push(p.psk
            ? { rule: 'VPN_PQ_OK', target, source: 'config', evidence: 'PresharedKey set; a symmetric secret is mixed into the handshake.' }
            : { rule: 'VPN_NO_PQ_KEX', target, source: 'config', evidence: 'No PresharedKey; the handshake relies on Curve25519 alone.' });
    }
    out.inventory.push({ asset: label, kind: 'wireguard', peers: peers.length, peersWithPresharedKey: peers.filter((p) => p.psk).length });
    return out;
}

/**
 * Replace inline OpenVPN key blocks (<key>...</key>, <tls-crypt>...) with "<tag>-inline", keeping
 * the same number of lines so later line numbers stay right. An unclosed block hides everything
 * after it: key material must never reach a report. Linear time on any input.
 */
export function redactInlineBlocks(text) {
    const lower = text.toLowerCase();
    const open = /<(key|tls-crypt-v2|tls-crypt|tls-auth|secret|cert|ca|pkcs12)>/gi;
    let out = '', pos = 0, m;
    // A tag on a comment line ("# <cert>", "; <key>") does not open a block, so a commented-out
    // tag cannot hide the rest of the file. Anything else is treated as a block: when in doubt,
    // hide. The comment state is tracked in one forward pass to stay linear.
    let scan = 0, first = '';
    while ((m = open.exec(text))) {
        for (; scan < m.index; scan++) {
            if (text[scan] === '\n') first = '';
            else if (!first && !/\s/.test(text[scan])) first = text[scan];
        }
        if (first === '#' || first === ';') continue;
        const tag = m[1].toLowerCase();
        const end = lower.indexOf(`</${tag}>`, open.lastIndex);
        const stop = end < 0 ? text.length : end + tag.length + 3;
        const newlines = (text.slice(m.index, stop).match(/\n/g) || []).length;
        out += `${text.slice(pos, m.index)}${tag}-inline${'\n'.repeat(newlines)}`;
        pos = stop;
        if (end < 0) break;
        open.lastIndex = stop;
        scan = stop; first = ''; // after a block, start fresh
    }
    return out + text.slice(pos);
}

function scanOpenvpn(text, label) {
    const out = { findings: [], inventory: [], notes: [] };
    const body = redactInlineBlocks(text);
    const opts = {};
    body.split(/\r?\n/).forEach((raw, i) => {
        const line = raw.trim();
        if (!line || line[0] === '#' || line[0] === ';') return;
        const m = /^[a-z][a-z0-9-]*/i.exec(line);
        if (m) opts[m[0].toLowerCase()] = { value: line.slice(m[0].length).trim(), line: i + 1 };
    });
    const at = (k) => `${label}:${opts[k].line}`;
    const wrapped = opts['tls-crypt'] || opts['tls-crypt-v2'] || opts['tls-crypt-inline'] || opts['tls-crypt-v2-inline'];
    const groups = opts['tls-groups'];
    if (opts['tls-version-min'] && /^1\.[01]\b/.test(opts['tls-version-min'].value)) out.findings.push({ rule: 'VPN_WEAK_CRYPTO', target: at('tls-version-min'), source: 'config', evidence: `tls-version-min ${opts['tls-version-min'].value}.` });
    for (const k of ['cipher', 'data-ciphers', 'data-ciphers-fallback']) {
        if (opts[k] && /\b(BF-CBC|DES-\w+|DES-EDE3-CBC|RC2-\w+|CAST5-\w+)\b/i.test(opts[k].value)) out.findings.push({ rule: 'VPN_WEAK_CRYPTO', target: at(k), source: 'config', evidence: `${k} ${opts[k].value}.` });
    }
    if (wrapped) {
        out.findings.push({ rule: 'VPN_PQ_OK', target: label, source: 'config', evidence: 'tls-crypt wraps the control channel with a pre-shared symmetric key, so a recorded handshake cannot be read without that key.' });
    } else if (groups && /mlkem/i.test(groups.value)) {
        out.findings.push({ rule: 'VPN_PQ_OK', target: at('tls-groups'), source: 'config', evidence: `tls-groups ${groups.value}.` });
    } else if (groups) {
        out.findings.push({ rule: 'VPN_NO_PQ_KEX', target: at('tls-groups'), source: 'config', evidence: `tls-groups ${groups.value} has no ML-KEM group.` });
    } else {
        out.findings.push({ rule: 'VPN_NO_PQ_KEX', target: label, source: 'config', evidence: 'No tls-crypt and no tls-groups. The key exchange is classical unless both ends use OpenSSL 3.5 or later.' });
    }
    out.inventory.push({ asset: label, kind: 'openvpn', tlsCrypt: Boolean(wrapped), tlsGroups: groups?.value || '(library default)', tlsVersionMin: opts['tls-version-min']?.value || '(default)' });
    return out;
}

/** Pure: scan one VPN config's text. `name` is used for labels and type detection. */
export function scanVpnText(text, name = 'vpn-config') {
    const kind = vpnKind(text, name);
    if (kind === 'wireguard') return scanWireguard(text, name);
    if (kind === 'openvpn') return scanOpenvpn(text, name);
    if (kind === 'strongswan') return scanStrongswan(text, name);
    return { findings: [], inventory: [], notes: [`${name}: not recognised as a strongSwan, WireGuard or OpenVPN config; skipped.`] };
}

const VPN_FILE = /\.(conf|ovpn|swanctl|secrets)$/i;
const MAX_CONFIG_BYTES = 5 * 1024 * 1024;

/** Scan VPN config files or folders (folders: *.conf and *.ovpn, one level deep). */
export function scanVpn(paths) {
    const out = { findings: [], inventory: [], notes: [] };
    for (const p of paths) {
        let files;
        try { files = statSync(p).isDirectory() ? readdirSync(p).filter((f) => VPN_FILE.test(f) && !/\.secrets$/i.test(f)).map((f) => join(p, f)) : [p]; } catch (e) { out.notes.push(`${p}: cannot read (${e.code || e.message}).`); continue; }
        for (const f of files) {
            let text;
            try {
                if (statSync(f).size > MAX_CONFIG_BYTES) { out.notes.push(`${basename(f)}: larger than 5 MB, so not a VPN config; skipped.`); continue; }
                text = readFileSync(f, 'utf8');
            } catch (e) { out.notes.push(`${f}: cannot read (${e.code || e.message}).`); continue; }
            const r = scanVpnText(text, basename(f));
            out.findings.push(...r.findings); out.inventory.push(...r.inventory); out.notes.push(...r.notes);
        }
    }
    return out;
}

// SSH scanner. Read-only and unauthenticated: it exchanges version banners and reads the server's
// SSH_MSG_KEXINIT, the unencrypted message that lists every key-exchange and host-key algorithm the
// server supports (RFC 4253, section 7.1). It then closes the connection. No login is attempted.
import net from 'node:net';
import { cutAt } from './text.js';

const PQ_KEX = /^(mlkem768x25519-sha256|mlkem768nistp256-sha256|mlkem1024nistp384-sha384|sntrup761x25519-sha512(@openssh\.com)?)$/;
const WEAK_KEX_NAMES = new Set(['diffie-hellman-group1-sha1', 'diffie-hellman-group14-sha1', 'diffie-hellman-group-exchange-sha1']);
// Names come from the server, so no backtracking regex: GSS-API SHA-1 methods look like gss-group14-sha1-<oid>.
const isWeakKex = (k) => WEAK_KEX_NAMES.has(k) || (k.startsWith('gss-') && k.includes('-sha1-'));
const MAX_PACKET = 256 * 1024;

export function parseSshTarget(input) {
    let s = cutAt(String(input ?? '').trim().replace(/^ssh:\/\//i, ''), '/');
    s = s.slice(s.lastIndexOf('@') + 1); // drop user@ (and any user:password@)
    if (!s) throw new Error('Empty SSH host');
    let host = s, port = 22;
    const b = /^\[([^\]]+)\](?::(\d+))?$/.exec(s);
    if (b) { host = b[1]; if (b[2]) port = Number(b[2]); }
    else if (!net.isIPv6(s)) { const m = /^([^:]+)(?::(\d+))?$/.exec(s); if (!m) throw new Error(`Bad SSH host: ${input}`); host = m[1]; if (m[2]) port = Number(m[2]); }
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error(`Bad port in: ${input}`);
    if (!net.isIP(host) && !/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*\.?$/i.test(host)) throw new Error(`Bad SSH host name: ${input}`);
    return { host: host.toLowerCase(), port };
}

/** Pure: parse an SSH binary packet holding KEXINIT. Returns null if the buffer is incomplete. */
export function parseKexinit(buf) {
    if (buf.length < 5) return null;
    const len = buf.readUInt32BE(0);
    if (len > MAX_PACKET || len < 2) throw new Error(`Implausible SSH packet length ${len}`);
    if (buf.length < 4 + len) return null;
    const padding = buf[4];
    const payload = buf.subarray(5, 4 + len - padding);
    if (payload[0] !== 20) throw new Error(`Expected KEXINIT (20), got message ${payload[0]}`);
    let o = 1 + 16; // message id + cookie
    const lists = [];
    for (let i = 0; i < 10; i++) {
        if (o + 4 > payload.length) throw new Error('Truncated KEXINIT');
        const n = payload.readUInt32BE(o); o += 4;
        if (o + n > payload.length) throw new Error('Truncated KEXINIT name-list');
        lists.push(payload.subarray(o, o + n).toString('ascii').split(',').filter(Boolean)); o += n;
    }
    return { kex: lists[0], hostKeys: lists[1], ciphers: lists[2], macs: lists[4], consumed: 4 + len };
}

/** Connect, exchange banners, read KEXINIT. Resolves { ok, banner, kexinit } or { ok:false, error }. */
export function probeSsh({ host, port }, { timeoutMs = 10000 } = {}) {
    return new Promise((resolve) => {
        let buf = Buffer.alloc(0), banner = null, done = false;
        const sock = net.connect({ host, port });
        const finish = (r) => { if (done) return; done = true; clearTimeout(timer); sock.destroy(); resolve(r); };
        const timer = setTimeout(() => finish({ ok: false, error: 'timeout', timeout: true }), timeoutMs);
        sock.on('connect', () => sock.write('SSH-2.0-pqc_readiness_check\r\n'));
        sock.on('error', (e) => finish({ ok: false, error: e.code || e.message }));
        sock.on('close', () => finish({ ok: false, error: banner ? 'closed before KEXINIT' : 'closed before banner' }));
        sock.on('data', (chunk) => {
            buf = Buffer.concat([buf, chunk]);
            if (buf.length > MAX_PACKET + 8192) return finish({ ok: false, error: 'response too large' });
            try {
                // RFC 4253 4.2: servers may send other lines before the version line.
                while (!banner) {
                    const nl = buf.indexOf(0x0a);
                    if (nl < 0) { if (buf.length > 8192) finish({ ok: false, error: 'no SSH banner' }); return; }
                    const line = buf.subarray(0, nl).toString('utf8').replace(/\r$/, '');
                    buf = buf.subarray(nl + 1);
                    if (line.startsWith('SSH-')) {
                        banner = line.slice(0, 255);
                        if (!/^SSH-(2\.0|1\.99)-/.test(banner)) return finish({ ok: false, error: `unsupported SSH version: ${banner}` });
                    }
                }
                const k = parseKexinit(buf);
                if (k) finish({ ok: true, banner, kexinit: k });
            } catch (e) { finish({ ok: false, error: e.message }); }
        });
    });
}

/** Pure: findings for one SSH probe result. */
export function classifySsh(target, r) {
    const findings = [];
    const add = (rule, evidence) => findings.push({ rule, target, source: 'ssh', evidence });
    if (!r.ok) return { findings, inventory: { asset: target, kind: 'ssh-server', reachable: false, error: r.error }, notes: [`${target}: not tested (${r.error}).`] };
    const { kex, hostKeys } = r.kexinit;
    const pq = kex.filter((k) => PQ_KEX.test(k));
    const weak = kex.filter(isWeakKex);
    if (pq.length) add('SSH_PQ_KEX_OK', `Offers ${pq.join(', ')}.`);
    else add('SSH_NO_PQ_KEX', `Key exchange offered: ${kex.filter((k) => !k.startsWith('ext-info') && !k.startsWith('kex-strict')).join(', ')}.`);
    if (weak.length) add('SSH_WEAK_KEX', `Offers ${weak.join(', ')}.`);
    const pqHostKeys = hostKeys.filter((h) => /mldsa|ml-dsa|slhdsa|slh-dsa/i.test(h));
    const pqNote = pqHostKeys.length ? ` Post-quantum host keys are offered too (${pqHostKeys.slice(0, 3).join(', ')}).` : '';
    if (hostKeys.some((h) => /^(rsa-sha2-|ssh-rsa)/.test(h))) add('SSH_HOSTKEY_RSA', `Host key algorithms: ${hostKeys.join(', ')}.${pqNote}`);
    else if (hostKeys.some((h) => /^(ssh-ed25519|ssh-ed448|ecdsa-sha2-|sk-ssh-ed25519|sk-ecdsa-sha2-)/.test(h))) add('SSH_HOSTKEY_EC', `Host key algorithms: ${hostKeys.join(', ')}.${pqNote}`);
    // ssh-rsa and ssh-dss sign with SHA-1, and so do their certificate forms.
    const legacy = hostKeys.filter((h) => /^(ssh-rsa|ssh-dss)(-cert-v0[01]@openssh\.com)?$/.test(h));
    if (legacy.length) add('SSH_HOSTKEY_SHA1', `Accepts ${legacy.join(', ')} host key signatures (SHA-1${legacy.some((h) => h.startsWith('ssh-dss')) ? ', and 1024-bit DSA' : ''}).`);
    return {
        findings,
        inventory: { asset: target, kind: 'ssh-server', reachable: true, software: r.banner.replace(/^SSH-[\d.]+-/, '').replace(/[^\x20-\x7e]/g, '?'), postQuantumKex: pq, postQuantumHostKeys: pqHostKeys, hostKeyAlgorithms: hostKeys },
        notes: [],
    };
}

export async function scanSsh(targets, { timeoutMs = 10000 } = {}) {
    const out = { findings: [], inventory: [], notes: [] };
    const seen = new Set();
    for (const t of targets || []) {
        const p = typeof t === 'string' ? parseSshTarget(t) : t;
        const label = `ssh://${net.isIPv6(p.host) ? `[${p.host}]` : p.host}:${p.port}`;
        if (seen.has(label)) continue;
        seen.add(label);
        const c = classifySsh(label, await probeSsh(p, { timeoutMs }));
        out.findings.push(...c.findings); out.inventory.push(c.inventory); out.notes.push(...c.notes);
    }
    return out;
}

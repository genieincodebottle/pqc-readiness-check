// TLS endpoint scanner. Each host gets five read-only handshakes:
//   hybrid   offers ONLY X25519MLKEM768 (TLS 1.3). A server without ML-KEM cannot complete it.
//   rsaKx    offers ONLY TLS 1.2 RSA key-transport suites (no ECDHE, no forward secrecy).
//   legacy   offers ONLY TLS 1.0 / 1.1.
//   base     a normal handshake, to read the certificate the server prefers.
//   rsaCert  advertises ONLY RSA signature algorithms, to find an RSA certificate on servers
//            that hold both an ECDSA and an RSA certificate (dual-certificate setups).
// Needs Node built with OpenSSL 3.5+ to offer ML-KEM; checkRuntime() reports that.
import tls from 'node:tls';
import net from 'node:net';
import { X509Certificate } from 'node:crypto';
import { cutAtAny } from './text.js';

const RSA_KX_SUITES = 'AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA256:AES256-SHA256:AES128-SHA:AES256-SHA';
const RSA_SIGALGS = 'rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512';
const CLIENT_SIDE_ERRORS = new Set(['ERR_SSL_NO_PROTOCOLS_AVAILABLE', 'ERR_SSL_NO_CIPHERS_AVAILABLE', 'ERR_SSL_NO_CIPHER_MATCH', 'ERR_INVALID_ARG_VALUE', 'ERR_TLS_INVALID_PROTOCOL_VERSION']);

export function checkRuntime() {
    const v = (process.versions.openssl || '0.0.0').split('.').map((n) => parseInt(n, 10));
    const ok = v[0] > 3 || (v[0] === 3 && v[1] >= 5);
    return { ok, openssl: process.versions.openssl, node: process.versions.node };
}

// Protocols: TLS from the first byte, or a plaintext opening (STARTTLS, SSLRequest) before TLS.
export const PROTOCOLS = {
    https: { port: 443, starttls: null }, tls: { port: 443, starttls: null },
    smtps: { port: 465, starttls: null }, imaps: { port: 993, starttls: null }, pop3s: { port: 995, starttls: null }, ldaps: { port: 636, starttls: null },
    smtp: { port: 25, starttls: 'smtp' }, submission: { port: 587, starttls: 'smtp' },
    imap: { port: 143, starttls: 'imap' }, pop3: { port: 110, starttls: 'pop3' },
    postgres: { port: 5432, starttls: 'postgres' }, postgresql: { port: 5432, starttls: 'postgres' },
};

/** "host", "host:port", "https://host/path", "smtp://mail:587", "[v6]:port", "v6" -> { host, port, proto }. */
export function parseTarget(raw) {
    let s = String(raw ?? '').trim();
    // Error messages never repeat credentials (postgres://user:password@host).
    const input = s.replace(/^([a-z][a-z0-9+.-]*:\/\/)?[^@/]*@/i, '$1***@');
    const scheme = /^([a-z][a-z0-9+.-]*):\/\//i.exec(s);
    const proto = scheme ? scheme[1].toLowerCase() : 'https';
    if (!PROTOCOLS[proto]) throw new Error(`Unsupported protocol "${proto}" in ${input}. Use one of: ${Object.keys(PROTOCOLS).join(', ')}`);
    s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').replace(/^[^@/]*@/, '');
    if (!s) throw new Error('Empty host');
    s = cutAtAny(s, '/?#');
    let host, port = PROTOCOLS[proto].port;
    const bracket = /^\[([^\]]+)\](?::(\d+))?$/.exec(s);
    if (bracket) { host = bracket[1]; if (bracket[2]) port = Number(bracket[2]); }
    else if (net.isIPv6(s)) host = s;
    else {
        const m = /^([^:]+)(?::(\d+))?$/.exec(s);
        if (!m) throw new Error(`Bad host: ${input}`);
        host = m[1]; if (m[2]) port = Number(m[2]);
    }
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error(`Bad port in: ${input}`);
    if (!net.isIP(host) && !/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*\.?$/i.test(host)) throw new Error(`Bad host name: ${input}`);
    // "example.com." is the same host; SNI must not carry the trailing dot (RFC 6066).
    return { host: host.toLowerCase().replace(/\.$/, ''), port, proto };
}

const label = ({ host, port, proto = 'https' }) => {
    const hp = net.isIPv6(host) ? `[${host}]:${port}` : `${host}:${port}`;
    return proto === 'https' ? hp : `${proto}://${hp}`;
};

/**
 * Run the plaintext opening of a STARTTLS-style protocol on a connected socket.
 * Resolves when the server is ready for the TLS handshake; rejects with a readable message.
 */
export function startTls(sock, kind, timeoutMs) {
    return new Promise((resolve, reject) => {
        let buf = '', stage = 0;
        const timer = setTimeout(() => fail('timeout during STARTTLS'), timeoutMs);
        const cleanup = () => { clearTimeout(timer); sock.removeListener('data', onData); sock.removeListener('error', onErr); sock.removeListener('close', onClose); };
        const fail = (m) => { cleanup(); reject(Object.assign(new Error(m), { code: m })); };
        const ok = () => { cleanup(); resolve(); };
        const onErr = (e) => fail(e.code || e.message);
        const onClose = () => fail('closed during STARTTLS');
        const lines = () => buf.split(/\r?\n/).slice(0, -1);
        const consume = () => { const all = lines(); buf = buf.slice(buf.lastIndexOf('\n') + 1); return all; };
        // Declared before any branch so cleanup() can always remove it.
        const onData = (chunk) => {
            if (kind === 'postgres') {
                // SSLRequest answer is a single byte: 'S' (TLS follows) or 'N' (no TLS).
                return chunk[0] === 0x53 ? ok() : fail('server does not accept TLS (SSLRequest answered N)');
            }
            buf += chunk.toString('latin1');
            if (buf.length > 65536) return fail('response too large during STARTTLS');
            if (kind === 'smtp') {
                const done = lines().find((l) => /^\d{3}( |$)/.test(l)); // last line of a reply: "NNN text" or a bare "NNN"
                if (!done) return;
                const all = consume();
                const code = done.slice(0, 3);
                if (stage === 0) { if (code !== '220') return fail(`SMTP greeting ${done.trim()}`); stage = 1; sock.write('EHLO pqc-readiness-check\r\n'); }
                else if (stage === 1) {
                    if (code !== '250') return fail(`SMTP EHLO ${done.trim()}`);
                    if (!all.some((l) => /^250[- ]STARTTLS\b/i.test(l))) return fail('server does not offer STARTTLS');
                    stage = 2; sock.write('STARTTLS\r\n');
                } else { code === '220' ? ok() : fail(`SMTP STARTTLS ${done.trim()}`); }
            } else if (kind === 'imap') {
                const all = consume();
                if (stage === 0 && all.some((l) => /^\* (OK|PREAUTH)/i.test(l))) { stage = 1; sock.write('a1 STARTTLS\r\n'); }
                else if (stage === 1) { const r = all.find((l) => /^a1 /i.test(l)); if (r) (/^a1 OK/i.test(r) ? ok() : fail(`IMAP STARTTLS ${r.trim()}`)); }
            } else if (kind === 'pop3') {
                const all = consume();
                if (!all.length) return;
                if (stage === 0) { if (!/^\+OK/.test(all[0])) return fail(`POP3 greeting ${all[0].trim()}`); stage = 1; sock.write('STLS\r\n'); }
                else { /^\+OK/.test(all[0]) ? ok() : fail(`POP3 STLS ${all[0].trim()}`); }
            }
        };
        sock.on('data', onData); sock.on('error', onErr); sock.on('close', onClose);
        if (kind === 'postgres') sock.write(Buffer.from([0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f])); // SSLRequest
    });
}

function handshake({ host, port, proto = 'https' }, options, timeoutMs) {
    return new Promise((resolve) => {
        let done = false, s, raw;
        const finish = (r) => { if (done) return; done = true; clearTimeout(hard); try { s?.destroy(); raw?.destroy(); } catch { /* ignore */ } resolve(r); };
        // Hard deadline covers DNS, connect and any STARTTLS opening.
        const hard = setTimeout(() => finish({ ok: false, error: 'timeout', timeout: true }), timeoutMs * 2 + 2000);
        const kind = PROTOCOLS[proto]?.starttls;
        const go = (socket) => {
            // rejectUnauthorized: false is deliberate. This is an inspection probe: it must finish the
            // handshake with servers whose certificate is expired, self-signed or for another name, to
            // report their key exchange and certificate. No application data is ever sent, and whether
            // the certificate was trusted is recorded (s.authorized) and shown in the report.
            s = tls.connect({ ...(socket ? { socket } : { host, port }), servername: net.isIP(host) ? undefined : host, rejectUnauthorized: false, timeout: timeoutMs, ...options }, () => {
                const peer = s.getPeerCertificate(true);
                finish({ ok: true, protocol: s.getProtocol(), cipher: s.getCipher()?.standardName, authorized: s.authorized, authorizationError: s.authorizationError ? String(s.authorizationError) : null, cert: certInfo(peer) });
            });
            s.on('error', (e) => finish({ ok: false, error: e.code || e.message, clientSide: CLIENT_SIDE_ERRORS.has(e.code) }));
            s.on('timeout', () => finish({ ok: false, error: 'timeout', timeout: true }));
        };
        if (!kind) {
            try { go(null); } catch (e) { finish({ ok: false, error: e.code || e.message, clientSide: true }); }
            return;
        }
        raw = net.connect({ host, port });
        raw.once('error', (e) => finish({ ok: false, error: e.code || e.message }));
        raw.once('connect', () => {
            startTls(raw, kind, timeoutMs)
                .then(() => { try { go(raw); } catch (e) { finish({ ok: false, error: e.code || e.message, clientSide: true }); } })
                .catch((e) => finish({ ok: false, error: e.message, starttlsFailed: true }));
        });
    });
}

function keyOf(c) {
    if (c.asn1Curve || c.nistCurve) return { type: 'EC', curve: c.asn1Curve || c.nistCurve, bits: c.bits };
    if (c.modulus) return { type: 'RSA', bits: c.bits };
    // Ed25519 / Ed448 certificates carry neither a curve name nor a modulus in getPeerCertificate().
    try {
        const t = new X509Certificate(c.raw).publicKey.asymmetricKeyType;
        if (t === 'ed25519' || t === 'ed448') return { type: 'EC', curve: t === 'ed25519' ? 'Ed25519' : 'Ed448', bits: t === 'ed25519' ? 256 : 456 };
        if (t) return { type: t.toUpperCase(), bits: c.bits };
    } catch { /* no raw certificate */ }
    return { type: 'unknown', bits: c.bits };
}

function certInfo(peer) {
    if (!peer || !Object.keys(peer).length) return null;
    const chain = [];
    const seen = new Set([peer.fingerprint256]);
    let c = peer.issuerCertificate;
    while (c && Object.keys(c).length && !seen.has(c.fingerprint256) && chain.length < 8) {
        seen.add(c.fingerprint256);
        const k = keyOf(c);
        chain.push({ subject: c.subject?.CN || c.subject?.O || '?', key: k.type === 'EC' ? `EC ${k.curve}` : `${k.type} ${k.bits}` });
        c = c.issuerCertificate;
    }
    return { subject: peer.subject?.CN, issuer: peer.issuer?.O || peer.issuer?.CN, validTo: peer.valid_to, fingerprint: peer.fingerprint256, key: keyOf(peer), chain };
}

export async function probeHost(target, { timeoutMs = 10000 } = {}) {
    const t = typeof target === 'string' ? parseTarget(target) : target;
    const [hybrid, rsaKx, legacy, base, rsaCert] = await Promise.all([
        handshake(t, { ecdhCurve: 'X25519MLKEM768', minVersion: 'TLSv1.3' }, timeoutMs),
        handshake(t, { minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2', ciphers: RSA_KX_SUITES }, timeoutMs),
        handshake(t, { minVersion: 'TLSv1', maxVersion: 'TLSv1.1', ciphers: 'DEFAULT@SECLEVEL=0' }, timeoutMs),
        handshake(t, {}, timeoutMs),
        handshake(t, { sigalgs: RSA_SIGALGS }, timeoutMs),
    ]);
    return { target: label(t), hybrid, rsaKx, legacy, base, rsaCert };
}

const keyLabel = (k) => (k.type === 'EC' ? (/^Ed/.test(k.curve) ? k.curve : `EC ${k.curve}`) : `${k.type} ${k.bits ?? '?'}`);

/** Pure: turn one probe result into raw findings, an inventory entry and untested notes. */
export function classifyHost(r) {
    const findings = [];
    const target = r.target;
    const add = (rule, evidence) => findings.push({ rule, target, source: 'hosts', evidence });
    const untestable = [];

    // Unreachable only when no probe at all completed: a server that speaks only TLS 1.0/1.1
    // fails the normal handshake but must still be reported.
    const probes = [r.base, r.hybrid, r.rsaKx, r.legacy, r.rsaCert].filter(Boolean);
    if (!probes.some((p) => p.ok)) {
        const why = r.base.starttlsFailed ? `TLS could not start: ${r.base.error}` : `unreachable (${r.base.error})`;
        return { findings, inventory: { asset: target, kind: 'tls-endpoint', reachable: false, error: r.base.error }, untestable: [why] };
    }
    if (r.hybrid.ok) add('TLS_HYBRID_OK', `Handshake offering only X25519MLKEM768 succeeded (${r.hybrid.protocol}).`);
    else if (r.hybrid.clientSide) untestable.push('hybrid key exchange (local OpenSSL cannot offer it)');
    else if (r.hybrid.timeout) untestable.push('hybrid key exchange (timed out)');
    else add('TLS_NO_HYBRID_KEX', `Handshake offering only X25519MLKEM768 failed (${r.hybrid.error}).`);

    if (r.rsaKx.ok) add('TLS_RSA_KEY_TRANSPORT', `Accepted ${r.rsaKx.cipher} on ${r.rsaKx.protocol}.`);
    else if (r.rsaKx.clientSide) untestable.push('RSA key transport (local OpenSSL refused to offer these suites)');
    else if (r.rsaKx.timeout) untestable.push('RSA key transport (timed out)');

    if (r.legacy.ok) add('TLS_LEGACY_VERSION', `Accepted ${r.legacy.protocol} (${r.legacy.cipher}).`);
    else if (r.legacy.clientSide) untestable.push('TLS 1.0/1.1 (local OpenSSL cannot offer them)');
    else if (r.legacy.timeout) untestable.push('TLS 1.0/1.1 (timed out)');

    const cert = r.base.cert || r.hybrid.cert || r.rsaKx.cert || r.legacy.cert;
    const certs = [];
    if (cert) certs.push(cert);
    const rsaAlt = r.rsaCert?.ok && r.rsaCert.cert;
    if (rsaAlt && (!cert || rsaAlt.fingerprint !== cert.fingerprint)) certs.push(rsaAlt);
    for (const c of certs) {
        const k = c.key;
        const alsoNote = c === rsaAlt && cert ? ' Served to clients that only accept RSA signatures (this server also has a different certificate).' : '';
        const before = findings.length;
        if (k.type === 'RSA') add(k.bits < 2048 ? 'CERT_RSA_WEAK' : 'CERT_RSA', `Leaf key RSA ${k.bits}, issuer ${c.issuer || '?'}, expires ${c.validTo || '?'}.${alsoNote}`);
        else if (k.type === 'EC') add('CERT_ECDSA', `Leaf key ${/^Ed/.test(k.curve) ? k.curve : `EC ${k.curve}`}, issuer ${c.issuer || '?'}, expires ${c.validTo || '?'}.`);
        // The second certificate gets its own fingerprint (stable across renewals, unlike the cert hash).
        if (c === rsaAlt && cert && findings.length > before) findings[findings.length - 1].fpKey = 'rsa-only-clients';
    }
    if (!r.base.ok && !r.hybrid.ok) untestable.push(`a normal handshake (${r.base.error}); results come from the probes that completed`);

    const ok = probes.find((p) => p.ok);
    const inventory = {
        asset: target, kind: 'tls-endpoint', reachable: true,
        protocol: (r.base.ok ? r.base : r.hybrid.ok ? r.hybrid : ok).protocol, cipher: (r.base.ok ? r.base : r.hybrid.ok ? r.hybrid : ok).cipher,
        hybridKeyExchange: r.hybrid.ok, rsaKeyTransport: r.rsaKx.ok, legacyTls: r.legacy.ok,
        certificates: certs.map((c) => ({ key: keyLabel(c.key), issuer: c.issuer, validTo: c.validTo, chain: c.chain })),
        trusted: r.base.ok ? r.base.authorized : null,
    };
    return { findings, inventory, untestable };
}

async function mapLimit(items, limit, fn) {
    const out = new Array(items.length);
    let i = 0;
    await Promise.all(Array.from({ length: Math.max(1, Math.min(limit, items.length)) }, async () => {
        while (i < items.length) { const k = i++; out[k] = await fn(items[k]); }
    }));
    return out;
}

/** Probe several hosts (deduplicated, at most `concurrency` at a time). */
export async function scanHosts(targets, { timeoutMs = 10000, concurrency = 8 } = {}) {
    const parsed = [];
    const seen = new Set();
    for (const t of targets || []) {
        const p = typeof t === 'string' ? parseTarget(t) : t;
        const key = label(p);
        if (!seen.has(key)) { seen.add(key); parsed.push(p); }
    }
    const results = await mapLimit(parsed, concurrency, (t) => probeHost(t, { timeoutMs }));
    const out = { findings: [], inventory: [], notes: [] };
    for (const r of results) {
        const c = classifyHost(r);
        out.findings.push(...c.findings);
        out.inventory.push(c.inventory);
        for (const u of c.untestable) out.notes.push(`${r.target}: not tested, ${u}.`);
    }
    return out;
}

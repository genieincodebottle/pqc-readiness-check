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

const RSA_KX_SUITES = 'AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA256:AES256-SHA256:AES128-SHA:AES256-SHA';
const RSA_SIGALGS = 'rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512';
const CLIENT_SIDE_ERRORS = new Set(['ERR_SSL_NO_PROTOCOLS_AVAILABLE', 'ERR_SSL_NO_CIPHERS_AVAILABLE', 'ERR_SSL_NO_CIPHER_MATCH', 'ERR_INVALID_ARG_VALUE', 'ERR_TLS_INVALID_PROTOCOL_VERSION']);

export function checkRuntime() {
    const v = (process.versions.openssl || '0.0.0').split('.').map((n) => parseInt(n, 10));
    const ok = v[0] > 3 || (v[0] === 3 && v[1] >= 5);
    return { ok, openssl: process.versions.openssl, node: process.versions.node };
}

/** "host", "host:port", "https://host/path", "[v6]:port", "v6" (no port) -> { host, port }. */
export function parseTarget(input) {
    let s = String(input ?? '').trim().replace(/^[a-z][a-z0-9+.-]*:\/\//i, '');
    if (!s) throw new Error('Empty host');
    s = s.replace(/[/?#].*$/, '');
    let host, port = 443;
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
    return { host: host.toLowerCase(), port };
}

const label = ({ host, port }) => (net.isIPv6(host) ? `[${host}]:${port}` : `${host}:${port}`);

function handshake({ host, port }, options, timeoutMs) {
    return new Promise((resolve) => {
        let done = false, s;
        const finish = (r) => { if (done) return; done = true; clearTimeout(hard); try { s?.destroy(); } catch { /* ignore */ } resolve(r); };
        // Hard deadline covers DNS and connect, which the socket timeout does not.
        const hard = setTimeout(() => finish({ ok: false, error: 'timeout', timeout: true }), timeoutMs + 2000);
        try {
            s = tls.connect({ host, port, servername: net.isIP(host) ? undefined : host, rejectUnauthorized: false, timeout: timeoutMs, ...options }, () => {
                const peer = s.getPeerCertificate(true);
                finish({ ok: true, protocol: s.getProtocol(), cipher: s.getCipher()?.standardName, authorized: s.authorized, authorizationError: s.authorizationError ? String(s.authorizationError) : null, cert: certInfo(peer) });
            });
        } catch (e) {
            finish({ ok: false, error: e.code || e.message, clientSide: true });
            return;
        }
        s.on('error', (e) => finish({ ok: false, error: e.code || e.message, clientSide: CLIENT_SIDE_ERRORS.has(e.code) }));
        s.on('timeout', () => finish({ ok: false, error: 'timeout', timeout: true }));
    });
}

function keyOf(c) {
    if (c.asn1Curve || c.nistCurve) return { type: 'EC', curve: c.asn1Curve || c.nistCurve, bits: c.bits };
    if (c.modulus) return { type: 'RSA', bits: c.bits };
    return { type: 'other', bits: c.bits };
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

const keyLabel = (k) => (k.type === 'EC' ? `EC ${k.curve}` : `${k.type} ${k.bits}`);

/** Pure: turn one probe result into raw findings, an inventory entry and untested notes. */
export function classifyHost(r) {
    const findings = [];
    const target = r.target;
    const add = (rule, evidence) => findings.push({ rule, target, source: 'hosts', evidence });
    const untestable = [];

    if (!r.base.ok && !r.hybrid.ok) {
        return { findings, inventory: { asset: target, kind: 'tls-endpoint', reachable: false, error: r.base.error }, untestable: [`unreachable (${r.base.error})`] };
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

    const cert = r.base.cert || r.hybrid.cert;
    const certs = [];
    if (cert) certs.push(cert);
    const rsaAlt = r.rsaCert?.ok && r.rsaCert.cert;
    if (rsaAlt && (!cert || rsaAlt.fingerprint !== cert.fingerprint)) certs.push(rsaAlt);
    for (const c of certs) {
        const k = c.key;
        const alsoNote = c === rsaAlt && cert ? ' Served to clients that only accept RSA signatures (this server also has a different certificate).' : '';
        if (k.type === 'RSA') add(k.bits < 2048 ? 'CERT_RSA_WEAK' : 'CERT_RSA', `Leaf key RSA ${k.bits}, issuer ${c.issuer || '?'}, expires ${c.validTo || '?'}.${alsoNote}`);
        else if (k.type === 'EC') add('CERT_ECDSA', `Leaf key EC ${k.curve}, issuer ${c.issuer || '?'}, expires ${c.validTo || '?'}.`);
    }

    const inventory = {
        asset: target, kind: 'tls-endpoint', reachable: true,
        protocol: r.base.protocol || r.hybrid.protocol, cipher: r.base.cipher || r.hybrid.cipher,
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

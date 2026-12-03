// TLS endpoint scanner. Each host gets four read-only handshakes:
//   hybrid  offers ONLY X25519MLKEM768 (TLS 1.3). A server without ML-KEM cannot complete it.
//   rsaKx   offers ONLY TLS 1.2 RSA key-transport suites (no ECDHE, no forward secrecy).
//   legacy  offers ONLY TLS 1.0 / 1.1.
//   base    a normal handshake, to read the certificate.
// Needs Node built with OpenSSL 3.5+ (Node 22 or later bundles it); checkRuntime() enforces that.
import tls from 'node:tls';

const RSA_KX_SUITES = 'AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA256:AES256-SHA256:AES128-SHA:AES256-SHA';
const CLIENT_SIDE_ERRORS = new Set(['ERR_SSL_NO_PROTOCOLS_AVAILABLE', 'ERR_SSL_NO_CIPHERS_AVAILABLE', 'ERR_SSL_NO_CIPHER_MATCH']);

export function checkRuntime() {
    const v = (process.versions.openssl || '0.0.0').split('.').map((n) => parseInt(n, 10));
    const ok = v[0] > 3 || (v[0] === 3 && v[1] >= 5);
    return { ok, openssl: process.versions.openssl, node: process.versions.node };
}

export function parseTarget(s) {
    const m = /^\[?([^\]]+?)\]?(?::(\d+))?$/.exec(String(s).trim().replace(/^https?:\/\//, '').replace(/\/.*$/, ''));
    if (!m) throw new Error(`Bad host: ${s}`);
    return { host: m[1], port: m[2] ? parseInt(m[2], 10) : 443 };
}

function handshake({ host, port }, options, timeoutMs) {
    return new Promise((resolve) => {
        let done = false;
        const finish = (r) => { if (!done) { done = true; resolve(r); } };
        let s;
        try {
            s = tls.connect({ host, port, servername: /^[\d.:]+$/.test(host) ? undefined : host, rejectUnauthorized: false, timeout: timeoutMs, ...options }, () => {
                const peer = s.getPeerCertificate(true);
                finish({ ok: true, protocol: s.getProtocol(), cipher: s.getCipher()?.standardName, authorized: s.authorized, authorizationError: s.authorizationError ? String(s.authorizationError) : null, cert: certInfo(peer) });
                s.end();
            });
        } catch (e) {
            finish({ ok: false, error: e.code || e.message, clientSide: true });
            return;
        }
        s.on('error', (e) => finish({ ok: false, error: e.code || e.message, clientSide: CLIENT_SIDE_ERRORS.has(e.code) }));
        s.on('timeout', () => { s.destroy(); finish({ ok: false, error: 'timeout', timeout: true }); });
    });
}

function certInfo(peer) {
    if (!peer || !Object.keys(peer).length) return null;
    const key = peer.asn1Curve || peer.nistCurve
        ? { type: 'EC', curve: peer.asn1Curve || peer.nistCurve, bits: peer.bits }
        : peer.modulus ? { type: 'RSA', bits: peer.bits } : { type: 'other', bits: peer.bits };
    const chain = [];
    let c = peer.issuerCertificate, guard = 0;
    while (c && guard++ < 6) {
        chain.push({ subject: c.subject?.CN || c.subject?.O || '?', key: c.asn1Curve || c.nistCurve ? `EC ${c.asn1Curve || c.nistCurve}` : `RSA ${c.bits}` });
        if (c.issuerCertificate === c) break;
        c = c.issuerCertificate;
    }
    return { subject: peer.subject?.CN, issuer: peer.issuer?.O || peer.issuer?.CN, validTo: peer.valid_to, key, chain };
}

export async function probeHost(target, { timeoutMs = 10000 } = {}) {
    const t = typeof target === 'string' ? parseTarget(target) : target;
    const [hybrid, rsaKx, legacy, base] = await Promise.all([
        handshake(t, { ecdhCurve: 'X25519MLKEM768', minVersion: 'TLSv1.3' }, timeoutMs),
        handshake(t, { minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2', ciphers: RSA_KX_SUITES }, timeoutMs),
        handshake(t, { minVersion: 'TLSv1', maxVersion: 'TLSv1.1', ciphers: 'DEFAULT@SECLEVEL=0' }, timeoutMs),
        handshake(t, {}, timeoutMs),
    ]);
    return { target: `${t.host}:${t.port}`, hybrid, rsaKx, legacy, base };
}

/** Pure: turn one probe result into raw findings and an inventory entry. */
export function classifyHost(r) {
    const findings = [];
    const target = r.target;
    const add = (rule, evidence) => findings.push({ rule, target, source: 'hosts', evidence });
    const untestable = [];

    if (!r.base.ok && !r.hybrid.ok) {
        return { findings, inventory: { asset: target, kind: 'tls-endpoint', reachable: false, error: r.base.error }, untestable: ['unreachable: ' + r.base.error] };
    }
    if (r.hybrid.ok) add('TLS_HYBRID_OK', `Handshake offering only X25519MLKEM768 succeeded (${r.hybrid.protocol}).`);
    else if (r.hybrid.clientSide) untestable.push('hybrid key exchange (local OpenSSL cannot offer it)');
    else add('TLS_NO_HYBRID_KEX', `Handshake offering only X25519MLKEM768 failed (${r.hybrid.error}).`);

    if (r.rsaKx.ok) add('TLS_RSA_KEY_TRANSPORT', `Accepted ${r.rsaKx.cipher} on ${r.rsaKx.protocol}.`);
    else if (r.rsaKx.clientSide) untestable.push('RSA key transport (local OpenSSL refused to offer these suites)');

    if (r.legacy.ok) add('TLS_LEGACY_VERSION', `Accepted ${r.legacy.protocol} (${r.legacy.cipher}).`);
    else if (r.legacy.clientSide) untestable.push('TLS 1.0/1.1 (local OpenSSL cannot offer them)');

    const cert = r.base.cert || r.hybrid.cert;
    if (cert?.key?.type === 'RSA') add(cert.key.bits < 2048 ? 'CERT_RSA_WEAK' : 'CERT_RSA', `Leaf key RSA ${cert.key.bits}, issuer ${cert.issuer || '?'}, expires ${cert.validTo || '?'}.`);
    else if (cert?.key?.type === 'EC') add('CERT_ECDSA', `Leaf key EC ${cert.key.curve}, issuer ${cert.issuer || '?'}.`);

    const inventory = {
        asset: target, kind: 'tls-endpoint', reachable: true,
        protocol: r.base.protocol || r.hybrid.protocol, cipher: r.base.cipher,
        hybridKeyExchange: r.hybrid.ok, rsaKeyTransport: r.rsaKx.ok, legacyTls: r.legacy.ok,
        certificate: cert ? { key: cert.key.type === 'EC' ? `EC ${cert.key.curve}` : `${cert.key.type} ${cert.key.bits}`, issuer: cert.issuer, validTo: cert.validTo, chain: cert.chain, trusted: r.base.authorized } : null,
    };
    return { findings, inventory, untestable };
}

export async function scanHosts(targets, opts = {}) {
    const results = await Promise.all(targets.map((t) => probeHost(t, opts)));
    const out = { findings: [], inventory: [], notes: [] };
    for (const r of results) {
        const c = classifyHost(r);
        out.findings.push(...c.findings);
        out.inventory.push(c.inventory);
        for (const u of c.untestable) out.notes.push(`${r.target}: not tested, ${u}`);
    }
    return out;
}

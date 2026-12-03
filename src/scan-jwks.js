// JWKS scanner: reads the public key set an identity provider or API uses to sign tokens
// (OpenID Connect, OAuth, any JWT issuer) and reports the key types. Public data only.
// Input: a JWKS URL, or an issuer URL (its /.well-known/openid-configuration is followed).
import net from 'node:net';

const MAX_BYTES = 1_000_000;
const MAX_REDIRECTS = 5;

/** True for loopback, private, link-local and unique-local IP literals (and "localhost"). */
export function isInternalHost(hostname) {
    const h = String(hostname).replace(/^\[|\]$/g, '').toLowerCase();
    if (h === 'localhost' || h.endsWith('.localhost')) return true;
    if (net.isIPv4(h)) {
        const [a, b] = h.split('.').map(Number);
        return a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127);
    }
    if (net.isIPv6(h)) {
        const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(h);
        if (mapped) return isInternalHost(mapped[1]);
        return h === '::1' || h === '::' || /^f[cd]/.test(h) || /^fe[89ab]/.test(h);
    }
    return false;
}

/**
 * Fetch JSON over https only, following at most 5 redirects by hand so every hop is checked,
 * reading at most 1 MB. URLs that came from a remote document (`fromRemote`) may not point at
 * internal addresses, so a hostile issuer cannot make the scanner fetch from your network.
 */
async function getJson(start, timeoutMs, { fromRemote = false } = {}) {
    const signal = AbortSignal.timeout(timeoutMs);
    let url = new URL(start);
    for (let hop = 0; ; hop++) {
        if (url.protocol !== 'https:') throw new Error(`refusing non-https URL ${url.origin}`);
        if ((fromRemote || hop > 0) && isInternalHost(url.hostname)) throw new Error(`refusing internal address ${url.hostname}`);
        const res = await fetch(url, { signal, headers: { accept: 'application/json' }, redirect: 'manual' });
        if (res.status >= 300 && res.status < 400 && res.headers.get('location')) {
            if (hop >= MAX_REDIRECTS) throw new Error('too many redirects');
            await res.body?.cancel();
            url = new URL(res.headers.get('location'), url);
            continue;
        }
        if (!res.ok) { await res.body?.cancel(); throw new Error(`HTTP ${res.status} from ${url.origin}${url.pathname}`); }
        if (Number(res.headers.get('content-length') || 0) > MAX_BYTES) { await res.body?.cancel(); throw new Error('response larger than 1 MB'); }
        const reader = res.body.getReader();
        const chunks = [];
        let size = 0;
        for (;;) {
            const { done, value } = await reader.read();
            if (done) break;
            size += value.byteLength;
            if (size > MAX_BYTES) { await reader.cancel(); throw new Error('response larger than 1 MB'); }
            chunks.push(value);
        }
        try { return { json: JSON.parse(Buffer.concat(chunks).toString('utf8').replace(/^﻿/, '')), url: url.toString() }; } catch { throw new Error(`not JSON: ${url.origin}${url.pathname}`); }
    }
}

/** https URL without credentials, query or fragment, and without a trailing slash. */
export function normaliseJwksTarget(input) {
    let s = String(input ?? '').trim();
    if (!s) throw new Error('Empty JWKS target');
    if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = `https://${s}`;
    let u;
    try { u = new URL(s); } catch { throw new Error('Bad JWKS URL'); }
    if (u.protocol !== 'https:') throw new Error(`JWKS targets must use https (got ${u.protocol.replace(':', '')})`);
    u.username = ''; u.password = ''; u.search = ''; u.hash = '';
    return u.toString().replace(/\/$/, '');
}

/** Bit length of a base64url big-endian integer (the RSA modulus "n"). */
export function base64urlBits(n) {
    if (typeof n !== 'string' || !n || !/^[A-Za-z0-9_-]+={0,2}$/.test(n)) return null;
    const buf = Buffer.from(n, 'base64url');
    let i = 0;
    while (i < buf.length && buf[i] === 0) i++;
    if (i === buf.length) return 0;
    return (buf.length - i - 1) * 8 + (32 - Math.clz32(buf[i]));
}

/** Pure: describe one JWK. */
export function describeJwk(k) {
    const kty = String(k?.kty || '');
    if (kty === 'RSA') { const bits = base64urlBits(k.n); return { family: 'RSA', detail: `RSA ${bits ?? '(size unknown)'}`, bits }; }
    if (kty === 'EC') return { family: 'EC', detail: `EC ${k.crv || '?'}` };
    if (kty === 'OKP') return { family: 'EC', detail: `OKP ${k.crv || '?'}` };
    if (kty === 'AKP' || /ML-DSA|SLH-DSA|ML-KEM/i.test(`${k.alg || ''}`)) return { family: 'PQ', detail: `${kty} ${k.alg || '?'}` };
    if (kty === 'oct') return { family: 'symmetric', detail: 'oct (symmetric)' };
    return { family: 'unknown', detail: kty || '?' };
}

/** Pure: findings for one key set. */
export function classifyJwks(target, keys) {
    const findings = [];
    const add = (rule, evidence) => findings.push({ rule, target, source: 'jwks', evidence });
    const valid = (Array.isArray(keys) ? keys : []).filter((k) => k && typeof k === 'object' && !Array.isArray(k));
    const described = valid.map((k) => ({ kid: typeof k.kid === 'string' ? k.kid.slice(0, 64) : null, use: typeof k.use === 'string' ? k.use : null, alg: typeof k.alg === 'string' ? k.alg : null, ...describeJwk(k) }));
    const list = (f) => described.filter(f).map((d) => `${d.kid ? `${String(d.kid).slice(0, 24)}: ` : ''}${d.detail}${d.use === 'enc' ? ' (encryption)' : ''}`).join(', ');
    const weak = described.filter((d) => d.family === 'RSA' && d.bits && d.bits < 2048);
    if (weak.length) add('JWKS_RSA_WEAK', `${list((d) => weak.includes(d))}.`);
    if (described.some((d) => d.family === 'RSA' && !weak.includes(d))) add('JWKS_RSA', `${list((d) => d.family === 'RSA' && !weak.includes(d))}.`);
    if (described.some((d) => d.family === 'EC')) add('JWKS_EC', `${list((d) => d.family === 'EC')}.`);
    if (described.some((d) => d.family === 'PQ')) add('JWKS_PQ', `${list((d) => d.family === 'PQ')}.`);
    const notes = described.some((d) => d.family === 'symmetric') ? [`${target}: publishes a symmetric (oct) key, which should never be public.`] : [];
    if (valid.length < (Array.isArray(keys) ? keys.length : 0)) notes.push(`${target}: ${keys.length - valid.length} entr(ies) in "keys" are not JSON objects and were skipped.`);
    return { findings, inventory: { asset: target, kind: 'jwks', keys: described.map((d) => ({ kid: d.kid, alg: d.alg, use: d.use, key: d.detail })) }, notes };
}

/** Resolve a target to its JWKS: direct JWKS URL, issuer discovery, or /.well-known/jwks.json. */
export async function fetchJwks(target, { timeoutMs = 10000 } = {}) {
    const url = normaliseJwksTarget(target);
    const tryKeys = async (u, opts) => {
        const { json, url: final } = await getJson(u, timeoutMs, opts);
        const where = `${new URL(final).origin}${new URL(final).pathname}`; // never the query string
        if (!json || !Array.isArray(json.keys)) throw new Error(`no "keys" array at ${where}`);
        return { jwksUri: where, keys: json.keys };
    };
    if (/\/(jwks|certs|keys)(\.json)?$|\.json$/i.test(new URL(url).pathname)) return tryKeys(url);
    let discovery = null;
    try { discovery = (await getJson(`${url}/.well-known/openid-configuration`, timeoutMs)).json; } catch { /* no discovery document: try the conventional path */ }
    if (discovery && typeof discovery.jwks_uri === 'string') return tryKeys(discovery.jwks_uri, { fromRemote: true });
    return tryKeys(`${url}/.well-known/jwks.json`);
}

export async function scanJwks(targets, { timeoutMs = 10000 } = {}) {
    const out = { findings: [], inventory: [], notes: [] };
    for (const t of [...new Set((targets || []).map(String))]) {
        let label;
        try {
            label = `jwks ${normaliseJwksTarget(t)}`;
            const { jwksUri, keys } = await fetchJwks(t, { timeoutMs });
            const c = classifyJwks(label, keys);
            out.findings.push(...c.findings); out.inventory.push({ ...c.inventory, jwksUri }); out.notes.push(...c.notes);
            if (!keys.length) out.notes.push(`${label}: the key set is empty.`);
        } catch (e) {
            out.notes.push(`${label || 'jwks target'}: not tested (${e.message}).`);
        }
    }
    return out;
}

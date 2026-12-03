// Cryptographic bill of materials (CBOM) in CycloneDX 1.6 format.
// Lists every algorithm, certificate and protocol the scan observed, where it was seen, and
// whether it is quantum-safe (nistQuantumSecurityLevel 0 means broken by a quantum computer).
// Only what was observed is listed; nothing is guessed from defaults.
import { randomUUID } from 'node:crypto';
import { VERSION } from './report.js';

const REPO = 'https://github.com/genieincodebottle/pqc-readiness-check';

// Pattern -> algorithm. Order matters: hybrids before their parts.
const ALGORITHMS = [
    { re: /X25519MLKEM768/i, name: 'X25519MLKEM768', primitive: 'kem', level: 3, family: 'hybrid' },
    { re: /mlkem768x25519-sha256/i, name: 'mlkem768x25519-sha256', primitive: 'kem', level: 3, family: 'hybrid' },
    { re: /mlkem768nistp256-sha256/i, name: 'mlkem768nistp256-sha256', primitive: 'kem', level: 3, family: 'hybrid' },
    { re: /mlkem1024nistp384-sha384/i, name: 'mlkem1024nistp384-sha384', primitive: 'kem', level: 5, family: 'hybrid' },
    { re: /sntrup761x25519-sha512/i, name: 'sntrup761x25519-sha512', primitive: 'kem', level: 1, family: 'hybrid' },
    { re: /(?<![x\d])(?:ML[-_]?KEM[-_]?|mlkem)(512|768|1024)(?!x)/i, name: (m) => `ML-KEM-${m[1]}`, primitive: 'kem', level: (m) => ({ 512: 1, 768: 3, 1024: 5 })[m[1]], oid: (m) => ({ 512: '2.16.840.1.101.3.4.4.1', 768: '2.16.840.1.101.3.4.4.2', 1024: '2.16.840.1.101.3.4.4.3' })[m[1]], family: 'pq' },
    { re: /(?:ML[-_]?DSA[-_]?|mldsa)(44|65|87)/i, name: (m) => `ML-DSA-${m[1]}`, primitive: 'signature', level: (m) => ({ 44: 2, 65: 3, 87: 5 })[m[1]], oid: (m) => ({ 44: '2.16.840.1.101.3.4.3.17', 65: '2.16.840.1.101.3.4.3.18', 87: '2.16.840.1.101.3.4.3.19' })[m[1]], family: 'pq' },
    { re: /SLH[-_]?DSA/i, name: 'SLH-DSA', primitive: 'signature', level: 1, family: 'pq' },
    { re: /\b(?:ssh-ed25519|ED25519|Ed25519|EdDSA)\b/, name: 'Ed25519', primitive: 'signature', level: 0, oid: '1.3.101.112', family: 'ec' },
    { re: /\bEd448\b|\bED448\b/, name: 'Ed448', primitive: 'signature', level: 0, oid: '1.3.101.113', family: 'ec' },
    { re: /(?:\bX25519\b(?!MLKEM)|curve25519-sha256)/i, name: 'X25519', primitive: 'key-agree', level: 0, oid: '1.3.101.110', family: 'ec' },
    { re: /(?:ecdsa-sha2-nistp|ECDSAP|ECDSA[ _-]|EC_SIGN_P|ECC_NIST_P|\bES|EC_secp|EC_prime|\bP-|secp|prime)(256|384|521)(?:v1|r1|SHA)?/i, name: (m) => `ECDSA-P${m[1]}`, primitive: 'signature', level: 0, curve: (m) => `secp${m[1]}r1`, oid: '1.2.840.10045.2.1', family: 'ec' },
    { re: /\b(?:EC|ECDSA|ECC)\b/, name: 'ECDSA', primitive: 'signature', level: 0, oid: '1.2.840.10045.2.1', family: 'ec' },
    // Not the DSA inside ML-DSA or SLH-DSA (a "-" counts as a word boundary).
    { re: /(?<![-\w])(?:ssh-dss|DSA)\b/, name: 'DSA', primitive: 'signature', level: 0, family: 'dlog' },
    { re: /\b(?:modp|ffdhe|diffie-hellman-group)(\d+)/i, name: (m) => `DH-${m[1]}`, primitive: 'key-agree', level: 0, family: 'dlog' },
    // Key size: the first standard RSA size in the same word or right after it ("RSA 2048",
    // "RSA_SIGN_PSS_2048_SHA256", "RSASHA256 2048-bit"); "rsa-sha2-512" is a hash size, not a key size.
    { re: /(?:\bRSA|rsa-sha2|ssh-rsa|RSASHA|\bRS(?=256|384|512\b)|\bPS(?=256|384|512\b))/i, name: 'RSA', primitive: 'signature', level: 0, bits: (m) => (/^[\w-]*?[ _-](1024|2048|3072|4096|8192)(?!\d)/.exec(m.input.slice(m.index, m.index + 48)) || [])[1], oid: '1.2.840.113549.1.1.1', family: 'rsa' },
    { re: /\b(?:GOOGLE_SYMMETRIC_ENCRYPTION|SYMMETRIC_DEFAULT|AES[-_]?256)/i, name: 'AES-256', primitive: 'block-cipher', level: 5, family: 'symmetric' },
];

/** Pure: algorithms named in a piece of text. */
export function detectAlgorithms(text) {
    const s = String(text ?? '');
    const found = new Map();
    let rest = s;
    for (const a of ALGORITHMS) {
        const g = new RegExp(a.re.source, a.re.flags.includes('g') ? a.re.flags : `${a.re.flags}g`);
        for (const m of rest.matchAll(g)) {
            const name = typeof a.name === 'function' ? a.name(m) : a.name;
            const bits = a.bits ? a.bits(m) : null;
            const primitive = a.family === 'rsa' && /decrypt|oaep|encrypt|transport|publicEncrypt|key exchange|kx/i.test(s) ? 'pke' : a.primitive;
            const key = `${name}|${bits || ''}|${primitive}`;
            if (!found.has(key)) found.set(key, {
                name: bits ? `${name}-${bits}` : name, primitive, family: a.family,
                level: typeof a.level === 'function' ? a.level(m) : a.level,
                curve: typeof a.curve === 'function' ? a.curve(m) : null,
                oid: typeof a.oid === 'function' ? a.oid(m) : a.oid || null,
                bits: bits ? Number(bits) : null,
            });
        }
        // Hybrids name their parts; remove them so "X25519MLKEM768" is not also listed as X25519.
        if (a.family === 'hybrid') rest = rest.replace(new RegExp(a.re.source, `${a.re.flags.replace('g', '')}g`), ' ');
    }
    // "RSA" without a size is dropped when the same text also names RSA with a size.
    const sized = [...found.values()].some((a) => a.family === 'rsa' && a.bits);
    return [...found.values()].filter((a) => !(sized && a.family === 'rsa' && !a.bits) && !(a.name === 'ECDSA' && [...found.values()].some((b) => /^ECDSA-P/.test(b.name))));
}

// Inventory fields that describe cryptography (asset names, issuers and hosts are left out so a
// host called rsa.example.com is not read as RSA).
const CRYPTO_FIELDS = ['key', 'keys', 'algorithm', 'algorithms', 'keyAlgorithm', 'keySpec', 'keyType', 'curve', 'certificates', 'hostKeyAlgorithms', 'postQuantumKex', 'postQuantumHostKeys', 'proposals', 'tlsGroups', 'groups', 'sslEcdhCurve', 'family', 'usage', 'purpose'];

function rowText(row) {
    return CRYPTO_FIELDS.filter((k) => row[k] != null).map((k) => {
        const v = row[k];
        if (k === 'certificates') return (v || []).map((c) => c.key).join(' ');
        if (k === 'keys' && Array.isArray(v)) return v.map((x) => (typeof x === 'object' ? `${x.alg || ''} ${x.key || ''}` : x)).join(' ');
        return typeof v === 'object' ? JSON.stringify(v) : String(v);
    }).join(' ');
}

const slug = (s) => String(s).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');

/** Build a CycloneDX 1.6 CBOM from a report. */
export function buildCbom(report, { serialNumber = `urn:uuid:${randomUUID()}` } = {}) {
    const algos = new Map(); // bom-ref -> component
    const others = [];
    const addAlgo = (a, location) => {
        const ref = `crypto/algorithm/${slug(a.name)}/${a.primitive}`;
        let c = algos.get(ref);
        if (!c) {
            c = {
                type: 'cryptographic-asset', 'bom-ref': ref, name: a.name,
                cryptoProperties: {
                    assetType: 'algorithm',
                    algorithmProperties: {
                        primitive: a.primitive,
                        ...(a.bits ? { parameterSetIdentifier: String(a.bits) } : {}),
                        ...(a.curve ? { curve: a.curve } : {}),
                        nistQuantumSecurityLevel: a.level,
                    },
                    ...(a.oid ? { oid: a.oid } : {}),
                },
                properties: [{ name: 'pqc-readiness-check:quantumSafe', value: String(a.level > 0) }],
                evidence: { occurrences: [] },
            };
            algos.set(ref, c);
        }
        const occ = c.evidence.occurrences;
        if (occ.length < 500 && !occ.some((o) => o.location === location)) occ.push({ location });
        return ref;
    };

    for (const row of report.inventory || []) {
        const location = String(row.asset ?? '');
        const refs = detectAlgorithms(rowText(row)).map((a) => {
            if (a.family === 'rsa' && !a.bits && row.bits) a = { ...a, name: `RSA-${row.bits}`, bits: row.bits };
            return addAlgo(a, location);
        });
        if (row.kind === 'tls-endpoint' && row.reachable) {
            if (row.hybridKeyExchange) refs.push(addAlgo(detectAlgorithms('X25519MLKEM768')[0], location));
            const version = String(row.protocol || '').replace(/^TLSv/, '');
            others.push({
                type: 'cryptographic-asset', 'bom-ref': `crypto/protocol/tls/${slug(location)}`, name: `TLS ${location}`,
                cryptoProperties: { assetType: 'protocol', protocolProperties: { type: 'tls', ...(version ? { version } : {}), ...(row.cipher ? { cipherSuites: [{ name: row.cipher }] } : {}), cryptoRefArray: [...new Set(refs)] } },
                properties: [{ name: 'pqc-readiness-check:hybridKeyExchange', value: String(Boolean(row.hybridKeyExchange)) }, { name: 'pqc-readiness-check:rsaKeyTransport', value: String(Boolean(row.rsaKeyTransport)) }],
            });
            (row.certificates || []).forEach((cert, i) => {
                const keyRef = detectAlgorithms(cert.key).map((a) => addAlgo(a, location))[0];
                const after = Date.parse(cert.validTo);
                others.push({
                    type: 'cryptographic-asset', 'bom-ref': `crypto/certificate/${slug(location)}/${i}`, name: `Certificate ${location}${i ? ` #${i + 1}` : ''}`,
                    cryptoProperties: { assetType: 'certificate', certificateProperties: { ...(cert.issuer ? { issuerName: String(cert.issuer) } : {}), ...(Number.isNaN(after) ? {} : { notValidAfter: new Date(after).toISOString() }), ...(keyRef ? { subjectPublicKeyRef: keyRef } : {}), certificateFormat: 'X.509' } },
                });
            });
        } else if (row.kind === 'ssh-server' && row.reachable) {
            others.push({
                type: 'cryptographic-asset', 'bom-ref': `crypto/protocol/ssh/${slug(location)}`, name: `SSH ${location}`,
                cryptoProperties: { assetType: 'protocol', protocolProperties: { type: 'ssh', cryptoRefArray: [...new Set(refs)] } },
            });
        }
    }
    return {
        bomFormat: 'CycloneDX', specVersion: '1.6', serialNumber, version: 1,
        metadata: {
            timestamp: report.generatedAt || new Date().toISOString(),
            tools: { components: [{ type: 'application', name: 'pqc-readiness-check', version: VERSION, externalReferences: [{ type: 'vcs', url: REPO }] }] },
            properties: [{ name: 'pqc-readiness-check:highestSeverity', value: report.summary?.worst || 'info' }],
        },
        components: [...[...algos.values()].sort((a, b) => a.name.localeCompare(b.name)), ...others],
    };
}

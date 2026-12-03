// DNSSEC scanner: asks a DNS resolver for a zone's DNSKEY records and reports the signing
// algorithms. Uses your system resolver by default (no third-party DNS service), UDP first and
// TCP when the answer is truncated. Read-only: one query per domain.
import dgram from 'node:dgram';
import net from 'node:net';
import dns from 'node:dns';
import { randomInt } from 'node:crypto';
import { cutAtAny } from './text.js';
import { canonicalIp } from './ip.js';

export const DNSSEC_ALGORITHMS = {
    1: 'RSAMD5', 3: 'DSA', 5: 'RSASHA1', 6: 'DSA-NSEC3-SHA1', 7: 'RSASHA1-NSEC3-SHA1', 8: 'RSASHA256', 10: 'RSASHA512',
    12: 'ECC-GOST', 13: 'ECDSAP256SHA256', 14: 'ECDSAP384SHA384', 15: 'ED25519', 16: 'ED448',
};
const RSA = new Set([1, 5, 7, 8, 10]);
const RSA_SHA1 = new Set([1, 5, 7]);
const EC = new Set([13, 14, 15, 16]);

export function normaliseDomain(input) {
    let s = cutAtAny(String(input ?? '').trim().toLowerCase().replace(/^[a-z]+:\/\//, ''), '/:?#').replace(/\.$/, '');
    if (!s || s.length > 253 || !/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/.test(s)) throw new Error(`Bad domain: ${input}`);
    return s;
}

/** Build a DNSKEY query with an EDNS0 record asking for answers up to 4096 bytes over UDP. */
export function buildQuery(domain, id = randomInt(0, 65536)) {
    const labels = domain.split('.').map((l) => { const b = Buffer.from(l, 'ascii'); return Buffer.concat([Buffer.from([b.length]), b]); });
    const header = Buffer.alloc(12);
    header.writeUInt16BE(id, 0); header.writeUInt16BE(0x0100, 2); header.writeUInt16BE(1, 4); header.writeUInt16BE(1, 10);
    const question = Buffer.concat([...labels, Buffer.from([0, 0, 48, 0, 1])]);
    const opt = Buffer.from([0, 0, 41, 0x10, 0x00, 0, 0, 0, 0, 0, 0]);
    return Buffer.concat([header, question, opt]);
}

function skipName(buf, o) {
    for (let guard = 0; guard < 128; guard++) {
        if (o >= buf.length) throw new Error('Truncated DNS name');
        const len = buf[o];
        if (len === 0) return o + 1;
        if ((len & 0xc0) === 0xc0) return o + 2;
        o += 1 + len;
    }
    throw new Error('DNS name too long');
}

/** RFC 3110: exponent length (1 byte, or 0 then 2 bytes), exponent, modulus. Returns modulus bits. */
export function rsaKeyBits(key) {
    let o = 1, eLen = key[0];
    if (eLen === 0) { eLen = key.readUInt16BE(1); o = 3; }
    const mod = key.subarray(o + eLen);
    let i = 0;
    while (i < mod.length && mod[i] === 0) i++;
    return i === mod.length ? 0 : (mod.length - i - 1) * 8 + (32 - Math.clz32(mod[i]));
}

/** Pure: parse a DNS response. Returns { id, truncated, rcode, keys: [{ flags, algorithm, bits }] }. */
export function parseResponse(buf) {
    if (buf.length < 12) throw new Error('Short DNS response');
    const id = buf.readUInt16BE(0), flags = buf.readUInt16BE(2);
    const qd = buf.readUInt16BE(4), an = buf.readUInt16BE(6);
    let o = 12;
    for (let i = 0; i < qd; i++) o = skipName(buf, o) + 4;
    const keys = [];
    for (let i = 0; i < an; i++) {
        o = skipName(buf, o);
        if (o + 10 > buf.length) throw new Error('Truncated DNS record');
        const type = buf.readUInt16BE(o), rdlen = buf.readUInt16BE(o + 8);
        const rdata = buf.subarray(o + 10, o + 10 + rdlen);
        o += 10 + rdlen;
        if (type === 48 && rdata.length >= 4) {
            const algorithm = rdata[3];
            keys.push({ flags: rdata.readUInt16BE(0), algorithm, bits: RSA.has(algorithm) ? rsaKeyBits(rdata.subarray(4)) : null });
        }
    }
    return { id, truncated: Boolean(flags & 0x0200), rcode: flags & 0x000f, keys };
}

/** "1.1.1.1", "1.1.1.1:5353", "::1", "[::1]:53" -> { host, port }. */
export function parseResolver(input) {
    const s = String(input ?? '').trim();
    let host = s, port = 53;
    const b = /^\[([^\]]+)\](?::(\d+))?$/.exec(s);
    const v4 = /^([^:]+):(\d+)$/.exec(s);
    if (b) { host = b[1]; if (b[2]) port = Number(b[2]); } else if (v4) { host = v4[1]; port = Number(v4[2]); }
    if (!net.isIP(host)) throw new Error(`DNS resolver must be an IP address (got "${s}")`);
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error(`Bad DNS resolver port in "${s}"`);
    return { host, port };
}

// Only a reply from the resolver, to our ID, that is a response, settles the query. Anything
// else (a stray or spoofed datagram) is ignored and we keep waiting until the timeout.
const matches = (buf, id) => buf.length >= 12 && buf.readUInt16BE(0) === id && (buf.readUInt16BE(2) & 0x8000) !== 0;
// Link-local IPv6 replies carry a zone ("fe80::1%15"), and IPv4 can arrive IPv6-mapped.
export const sameAddress = (a, b) => {
    const x = canonicalIp(a), y = canonicalIp(b);
    return x !== null && x === y;
};

function udpQuery({ host, port }, packet, id, timeoutMs) {
    return new Promise((resolve, reject) => {
        const sock = dgram.createSocket(net.isIPv6(host) ? 'udp6' : 'udp4');
        const done = (fn, v) => { clearTimeout(timer); try { sock.close(); } catch { /* closed */ } fn(v); };
        const timer = setTimeout(() => done(reject, new Error('DNS timeout')), timeoutMs);
        sock.on('message', (m, rinfo) => { if (sameAddress(rinfo.address, host) && rinfo.port === port && matches(m, id)) done(resolve, m); });
        sock.on('error', (e) => done(reject, e));
        sock.send(packet, port, host);
    });
}

function tcpQuery({ host, port }, packet, id, timeoutMs) {
    return new Promise((resolve, reject) => {
        const len = Buffer.alloc(2); len.writeUInt16BE(packet.length);
        let buf = Buffer.alloc(0);
        const sock = net.connect({ host, port }, () => sock.write(Buffer.concat([len, packet])));
        const done = (fn, v) => { clearTimeout(timer); sock.destroy(); fn(v); };
        const timer = setTimeout(() => done(reject, new Error('DNS timeout')), timeoutMs);
        sock.on('data', (c) => {
            buf = Buffer.concat([buf, c]);
            if (buf.length > 70000) return done(reject, new Error('DNS response too large'));
            if (buf.length >= 2 && buf.length >= 2 + buf.readUInt16BE(0)) {
                const msg = buf.subarray(2, 2 + buf.readUInt16BE(0));
                matches(msg, id) ? done(resolve, msg) : done(reject, new Error('DNS response did not match the query'));
            }
        });
        sock.on('error', (e) => done(reject, e));
        sock.on('close', () => done(reject, new Error('DNS connection closed early')));
    });
}

const RCODES = { 1: 'FORMERR', 2: 'SERVFAIL (for a signed zone, often a broken DNSSEC chain)', 4: 'NOTIMP', 5: 'REFUSED' };

export async function queryDnskey(domain, { resolver, timeoutMs = 5000 } = {}) {
    if (resolver) return queryOne(domain, parseResolver(resolver), timeoutMs);
    // System resolvers: try each in order, as the operating system does.
    const servers = dns.getServers();
    if (!servers.length) throw new Error('no DNS resolver configured; pass one with --resolver');
    let last;
    for (const s of servers) {
        try { return await queryOne(domain, parseResolver(s), timeoutMs); } catch (e) {
            last = e;
            if (/^resolver answered/.test(e.message)) throw e; // a real answer: do not ask another server
        }
    }
    throw last;
}

async function queryOne(domain, server, timeoutMs) {
    const id = randomInt(0, 65536);
    const packet = buildQuery(domain, id);
    let res = parseResponse(await udpQuery(server, packet, id, timeoutMs));
    if (res.truncated) res = parseResponse(await tcpQuery(server, packet, id, timeoutMs));
    // NOERROR and NXDOMAIN are answers; anything else means we learned nothing about the zone.
    if (res.rcode !== 0 && res.rcode !== 3) throw new Error(`resolver answered ${RCODES[res.rcode] || `rcode ${res.rcode}`}`);
    return { ...res, resolver: net.isIPv6(server.host) ? `[${server.host}]:${server.port}` : `${server.host}:${server.port}` };
}

/** Pure: findings for one domain's DNSKEY answer. */
export function classifyDnssec(target, res) {
    const findings = [];
    const add = (rule, evidence) => findings.push({ rule, target, source: 'dnssec', evidence });
    const notes = [];
    if (res.rcode === 3) return { findings, inventory: { asset: target, kind: 'dnssec', signed: null, error: 'NXDOMAIN' }, notes: [`${target}: domain does not exist.`] };
    if (!res.keys.length) return { findings, inventory: { asset: target, kind: 'dnssec', signed: false }, notes: [`${target}: no DNSKEY records, so the zone is not DNSSEC-signed (or this is not the zone apex).`] };
    const desc = (k) => `${DNSSEC_ALGORITHMS[k.algorithm] || `algorithm ${k.algorithm}`}${k.bits ? ` ${k.bits}-bit` : ''} ${k.flags & 1 ? 'KSK' : 'ZSK'}`;
    const algs = [...new Set(res.keys.map((k) => k.algorithm))];
    const sha1 = res.keys.filter((k) => RSA_SHA1.has(k.algorithm));
    const rsa = res.keys.filter((k) => RSA.has(k.algorithm) && !RSA_SHA1.has(k.algorithm));
    const ec = res.keys.filter((k) => EC.has(k.algorithm));
    if (sha1.length) add('DNSSEC_RSA_SHA1', `${sha1.map(desc).join(', ')}.`);
    const legacy = res.keys.filter((k) => [3, 6, 12].includes(k.algorithm));
    if (legacy.length) add('DNSSEC_LEGACY_ALG', `${legacy.map(desc).join(', ')}.`);
    const short = res.keys.filter((k) => RSA.has(k.algorithm) && k.bits && k.bits < 2048);
    if (short.length) add('DNSSEC_RSA_SHORT', `${short.map(desc).join(', ')}.`);
    if (rsa.length) add('DNSSEC_RSA', `${rsa.map(desc).join(', ')}.`);
    if (ec.length) add('DNSSEC_EC', `${ec.map(desc).join(', ')}.`);
    return { findings, inventory: { asset: target, kind: 'dnssec', signed: true, algorithms: algs.map((a) => DNSSEC_ALGORITHMS[a] || String(a)), keys: res.keys.map(desc) }, notes };
}

export async function scanDnssec(domains, { resolver, timeoutMs = 5000 } = {}) {
    const out = { findings: [], inventory: [], notes: [] };
    for (const d of [...new Set((domains || []).map(normaliseDomain))]) {
        const target = `dnssec ${d}`;
        try {
            const c = classifyDnssec(target, await queryDnskey(d, { resolver, timeoutMs }));
            out.findings.push(...c.findings); out.inventory.push(c.inventory); out.notes.push(...c.notes);
        } catch (e) { out.notes.push(`${target}: not tested (${e.message}).`); }
    }
    return out;
}

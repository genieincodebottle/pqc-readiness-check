// SSH, STARTTLS, DNSSEC and JWKS: protocol parsing against crafted bytes and local fake servers.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { parseSshTarget, parseKexinit, probeSsh, classifySsh } from '../src/scan-ssh.js';
import { startTls } from '../src/scan-hosts.js';
import { buildQuery, parseResponse, rsaKeyBits, classifyDnssec, normaliseDomain } from '../src/scan-dnssec.js';
import { describeJwk, classifyJwks, normaliseJwksTarget, base64urlBits } from '../src/scan-jwks.js';

const rules = (c) => c.findings.map((f) => f.rule).sort();

// ---------------------------------------------------------------- SSH

function kexinitPacket(kex, hostKeys) {
    const lists = [kex, hostKeys, ['aes256-gcm@openssh.com'], ['aes256-gcm@openssh.com'], ['hmac-sha2-256'], ['hmac-sha2-256'], ['none'], ['none'], [], []];
    const parts = [Buffer.from([20]), Buffer.alloc(16, 7)];
    for (const l of lists) { const s = Buffer.from(l.join(','), 'ascii'); const n = Buffer.alloc(4); n.writeUInt32BE(s.length); parts.push(n, s); }
    parts.push(Buffer.from([0]), Buffer.alloc(4));
    const payload = Buffer.concat(parts);
    const pad = 8 - ((payload.length + 5) % 8) + 4;
    const head = Buffer.alloc(5); head.writeUInt32BE(1 + payload.length + pad); head[4] = pad;
    return Buffer.concat([head, payload, Buffer.alloc(pad)]);
}

test('parseSshTarget: hosts, ports, users and IPv6', () => {
    assert.deepEqual(parseSshTarget('git@GitHub.com'), { host: 'github.com', port: 22 });
    assert.deepEqual(parseSshTarget('ssh://example.com:2222'), { host: 'example.com', port: 2222 });
    assert.deepEqual(parseSshTarget('[2001:db8::1]:2222'), { host: '2001:db8::1', port: 2222 });
    for (const bad of ['', 'example.com:0', 'exa mple.com']) assert.throws(() => parseSshTarget(bad));
});

test('parseKexinit reads the name-lists and waits for a full packet', () => {
    const pkt = kexinitPacket(['mlkem768x25519-sha256', 'curve25519-sha256'], ['ssh-ed25519', 'rsa-sha2-512']);
    const k = parseKexinit(pkt);
    assert.deepEqual(k.kex, ['mlkem768x25519-sha256', 'curve25519-sha256']);
    assert.deepEqual(k.hostKeys, ['ssh-ed25519', 'rsa-sha2-512']);
    assert.equal(parseKexinit(pkt.subarray(0, 20)), null);
    const bad = Buffer.from(pkt); bad[5] = 21;
    assert.throws(() => parseKexinit(bad), /KEXINIT/);
});

test('classifySsh: post-quantum kex, weak kex and legacy host keys', () => {
    const r = (kex, hostKeys) => ({ ok: true, banner: 'SSH-2.0-OpenSSH_9.9', kexinit: { kex, hostKeys } });
    assert.deepEqual(rules(classifySsh('s', r(['mlkem768x25519-sha256'], ['ssh-ed25519']))), ['SSH_HOSTKEY_EC', 'SSH_PQ_KEX_OK']);
    assert.deepEqual(rules(classifySsh('s', r(['curve25519-sha256', 'diffie-hellman-group1-sha1'], ['ssh-rsa']))), ['SSH_HOSTKEY_RSA', 'SSH_HOSTKEY_SHA1', 'SSH_NO_PQ_KEX', 'SSH_WEAK_KEX']);
    const down = classifySsh('s', { ok: false, error: 'ECONNREFUSED' });
    assert.equal(down.findings.length, 0);
    assert.match(down.notes[0], /not tested/);
});

test('probeSsh talks to a local SSH-like server and reads its KEXINIT', async () => {
    const server = net.createServer((s) => {
        s.on('error', () => {});
        s.write('a pre-banner line\r\nSSH-2.0-FakeSSH_1.0\r\n');
        s.write(kexinitPacket(['sntrup761x25519-sha512@openssh.com'], ['ssh-ed25519']));
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    try {
        const res = await probeSsh({ host: '127.0.0.1', port: server.address().port }, { timeoutMs: 3000 });
        assert.equal(res.ok, true);
        assert.equal(res.banner, 'SSH-2.0-FakeSSH_1.0');
        assert.deepEqual(res.kexinit.kex, ['sntrup761x25519-sha512@openssh.com']);
    } finally { server.close(); }
});

// ---------------------------------------------------------------- STARTTLS

async function withServer(handler, fn) {
    const server = net.createServer((s) => { s.on('error', () => {}); handler(s); });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    const sock = net.connect({ host: '127.0.0.1', port: server.address().port });
    sock.on('error', () => {});
    try { await new Promise((r) => sock.once('connect', r)); return await fn(sock); } finally { sock.destroy(); server.close(); }
}

const smtp = (offer) => (s) => {
    s.write('220 mx.example ESMTP\r\n');
    s.on('data', (d) => {
        const line = d.toString();
        if (/^EHLO/.test(line)) s.write(`250-mx.example\r\n250-SIZE 1000\r\n${offer ? '250 STARTTLS' : '250 8BITMIME'}\r\n`);
        else if (/^STARTTLS/.test(line)) s.write('220 Ready to start TLS\r\n');
    });
};

test('STARTTLS: SMTP upgrade succeeds when offered and fails clearly when not', async () => {
    await withServer(smtp(true), (sock) => startTls(sock, 'smtp', 3000));
    await assert.rejects(withServer(smtp(false), (sock) => startTls(sock, 'smtp', 3000)), /does not offer STARTTLS/);
});

test('STARTTLS: IMAP, POP3 and PostgreSQL openings', async () => {
    await withServer((s) => { s.write('* OK IMAP ready\r\n'); s.on('data', () => s.write('a1 OK Begin TLS\r\n')); }, (sock) => startTls(sock, 'imap', 3000));
    await withServer((s) => { s.write('+OK POP3 ready\r\n'); s.on('data', () => s.write('+OK Begin TLS\r\n')); }, (sock) => startTls(sock, 'pop3', 3000));
    await withServer((s) => s.on('data', () => s.write('S')), (sock) => startTls(sock, 'postgres', 3000));
    await assert.rejects(withServer((s) => s.on('data', () => s.write('N')), (sock) => startTls(sock, 'postgres', 3000)), /does not accept TLS/);
});

// ---------------------------------------------------------------- DNSSEC

function dnskeyResponse(id, records, { tc = false, rcode = 0 } = {}) {
    const q = buildQuery('example.com', id);
    const question = q.subarray(12, q.length - 11);
    const header = Buffer.alloc(12);
    header.writeUInt16BE(id, 0); header.writeUInt16BE(0x8180 | (tc ? 0x0200 : 0) | rcode, 2); header.writeUInt16BE(1, 4); header.writeUInt16BE(records.length, 6);
    const answers = records.map(({ flags, alg, key }) => {
        const rdata = Buffer.concat([Buffer.from([flags >> 8, flags & 255, 3, alg]), key]);
        const rr = Buffer.alloc(12);
        rr.writeUInt16BE(0xc00c, 0); rr.writeUInt16BE(48, 2); rr.writeUInt16BE(1, 4); rr.writeUInt32BE(3600, 6); rr.writeUInt16BE(rdata.length, 10);
        return Buffer.concat([rr, rdata]);
    });
    return Buffer.concat([header, question, ...answers]);
}
const rsaKey = (bits) => Buffer.concat([Buffer.from([3, 1, 0, 1]), Buffer.from([0x80]), Buffer.alloc(bits / 8 - 1, 1)]);

test('DNSSEC: query layout, RFC 3110 key size and response parsing', () => {
    const q = buildQuery('example.com', 0x1234);
    assert.equal(q.readUInt16BE(0), 0x1234);
    assert.equal(q.readUInt16BE(10), 1, 'one EDNS0 additional record');
    assert.equal(rsaKeyBits(rsaKey(2048)), 2048);
    assert.equal(rsaKeyBits(Buffer.concat([Buffer.from([0, 0, 3, 1, 0, 1]), Buffer.from([0x01]), Buffer.alloc(127)])), 1017);
    const res = parseResponse(dnskeyResponse(7, [{ flags: 257, alg: 8, key: rsaKey(2048) }, { flags: 256, alg: 13, key: Buffer.alloc(64, 2) }]));
    assert.deepEqual(res, { id: 7, truncated: false, rcode: 0, keys: [{ flags: 257, algorithm: 8, bits: 2048 }, { flags: 256, algorithm: 13, bits: null }] });
    assert.equal(parseResponse(dnskeyResponse(7, [], { tc: true })).truncated, true);
    assert.throws(() => parseResponse(Buffer.alloc(4)), /Short/);
});

test('DNSSEC: classify RSA, short RSA, SHA-1, EC and unsigned zones', () => {
    const c = (keys, extra = {}) => rules(classifyDnssec('dnssec example.com', { rcode: 0, keys, ...extra }));
    assert.deepEqual(c([{ flags: 257, algorithm: 8, bits: 2048 }, { flags: 256, algorithm: 8, bits: 1024 }]), ['DNSSEC_RSA', 'DNSSEC_RSA_SHORT']);
    assert.deepEqual(c([{ flags: 257, algorithm: 7, bits: 2048 }]), ['DNSSEC_RSA_SHA1']);
    assert.deepEqual(c([{ flags: 257, algorithm: 13, bits: null }]), ['DNSSEC_EC']);
    assert.deepEqual(c([]), []);
    assert.match(classifyDnssec('d', { rcode: 0, keys: [] }).notes[0], /not DNSSEC-signed/);
    assert.equal(normaliseDomain('https://Example.COM/path'), 'example.com');
    assert.throws(() => normaliseDomain('bad domain'));
});

// ---------------------------------------------------------------- JWKS

test('JWKS: key description, classification and target rules', () => {
    const n2048 = Buffer.concat([Buffer.from([0xc1]), Buffer.alloc(255, 9)]).toString('base64url');
    const n1024 = Buffer.concat([Buffer.from([0xc1]), Buffer.alloc(127, 9)]).toString('base64url');
    assert.equal(base64urlBits(n2048), 2048);
    assert.deepEqual(describeJwk({ kty: 'RSA', n: n2048 }), { family: 'RSA', detail: 'RSA 2048', bits: 2048 });
    assert.equal(describeJwk({ kty: 'OKP', crv: 'Ed25519' }).family, 'EC');
    assert.equal(describeJwk({ kty: 'AKP', alg: 'ML-DSA-65' }).family, 'PQ');
    const c = classifyJwks('jwks idp', [{ kty: 'RSA', kid: 'a', n: n2048 }, { kty: 'RSA', kid: 'b', n: n1024 }, { kty: 'EC', crv: 'P-256' }, { kty: 'oct', k: 'x' }]);
    assert.deepEqual(rules(c), ['JWKS_EC', 'JWKS_RSA', 'JWKS_RSA_WEAK']);
    assert.match(c.notes[0], /symmetric/);
    assert.equal(normaliseJwksTarget('login.example.com/'), 'https://login.example.com');
    assert.throws(() => normaliseJwksTarget('http://login.example.com'), /https/);
});

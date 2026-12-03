import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { scanText, scanCode } from '../src/scan-code.js';

const rules = (text, opts) => [...new Set(scanText(text, opts).map((h) => h.rule))].sort();

test('finds RSA signing, encryption and keygen across languages', () => {
    assert.deepEqual(rules("jwt.sign(payload, key, { algorithm: 'RS256' })"), ['CODE_RSA_SIGNATURE']);
    assert.deepEqual(rules('const out = crypto.publicEncrypt(pub, buf);'), ['CODE_RSA_ENCRYPTION']);
    assert.deepEqual(rules('key = rsa.generate_private_key(public_exponent=65537, key_size=2048)'), ['CODE_RSA_KEYGEN']);
    assert.deepEqual(rules('Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");'), ['CODE_RSA_ENCRYPTION']);
});

test('finds elliptic-curve use but treats the hybrid group as post-quantum', () => {
    assert.deepEqual(rules("const header = { alg: 'ES256' };"), ['CODE_EC_SIGNATURE']);
    assert.deepEqual(rules('const ecdh = crypto.createECDH("prime256v1");'), ['CODE_ECDH']);
    assert.deepEqual(rules('k = ec.generate_private_key(ec.SECP256R1())'), ['CODE_EC_SIGNATURE']);
    assert.deepEqual(rules("tls.connect({ ecdhCurve: 'X25519MLKEM768' })"), ['CODE_PQC_PRESENT']);
});

test('weak primitives and legacy TLS', () => {
    assert.deepEqual(rules("crypto.createHash('md5').update(x)"), ['CODE_WEAK_HASH']);
    assert.deepEqual(rules("crypto.createCipheriv('aes-128-ecb', k, null)"), ['CODE_WEAK_CIPHER']);
    assert.deepEqual(rules("https.request({ minVersion: 'TLSv1.1' })"), ['CODE_TLS_LEGACY']);
    assert.deepEqual(rules('ssl_protocols TLSv1.2 TLSv1.3;'), []);
    assert.deepEqual(rules('ssl_protocols TLSv1 TLSv1.2;'), ['CODE_TLS_LEGACY']);
});

test('comment-only lines are ignored, except committed private keys', () => {
    assert.deepEqual(rules("// we used to sign with 'RS256'"), []);
    const hits = scanText('-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----');
    assert.equal(hits[0].rule, 'CODE_PRIVATE_KEY');
    assert.equal(hits[0].snippet, '(key material hidden)');
});

test('scanCode walks a tree, skips dependency folders and groups by file', () => {
    const dir = mkdtempSync(join(tmpdir(), 'pqc-code-'));
    mkdirSync(join(dir, 'src'));
    mkdirSync(join(dir, 'node_modules', 'lib'), { recursive: true });
    writeFileSync(join(dir, 'src', 'auth.js'), "sign(a, { algorithm: 'RS256' });\nverify(b, { algorithm: 'RS256' });\n");
    writeFileSync(join(dir, 'node_modules', 'lib', 'x.js'), "crypto.publicEncrypt(k, b)\n");
    writeFileSync(join(dir, 'README.md'), "RS256 in docs is not scanned\n");
    const out = scanCode([dir]);
    assert.equal(out.findings.length, 1);
    assert.equal(out.findings[0].rule, 'CODE_RSA_SIGNATURE');
    assert.deepEqual(out.findings[0].locations, [1, 2]);
    assert.match(out.notes.join(' '), /Crypto-agility signal/);
});

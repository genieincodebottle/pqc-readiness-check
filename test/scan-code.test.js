import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { scanText, scanCode, redactSnippet } from '../src/scan-code.js';

const rules = (text, opts) => [...new Set(scanText(text, opts).map((h) => h.rule))].sort();
const tree = (files) => {
    const dir = mkdtempSync(join(tmpdir(), 'pqc-code-'));
    for (const [p, body] of Object.entries(files)) {
        mkdirSync(join(dir, p, '..'), { recursive: true });
        writeFileSync(join(dir, p), body);
    }
    return dir;
};

test('finds RSA signing, encryption and keygen across languages', () => {
    assert.deepEqual(rules("jwt.sign(payload, key, { algorithm: 'RS256' })"), ['CODE_RSA_SIGNATURE']);
    assert.deepEqual(rules('const out = crypto.publicEncrypt(pub, buf);'), ['CODE_RSA_ENCRYPTION']);
    assert.deepEqual(rules('key = rsa.generate_private_key(public_exponent=65537, key_size=2048)'), ['CODE_RSA_KEYGEN']);
    assert.deepEqual(rules('Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");'), ['CODE_RSA_ENCRYPTION']);
    assert.deepEqual(rules('priv, _ := rsa.GenerateKey(rand.Reader, 2048)'), ['CODE_RSA_KEYGEN']);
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

test('snippets hide long strings and tokens that may be secrets', () => {
    const s = redactSnippet("jwt.sign(p, 'super-secret-signing-value-123456', { algorithm: 'RS256' })");
    assert.ok(!s.includes('super-secret'));
    assert.match(s, /RS256/);
    assert.ok(!redactSnippet(`token = ${'A'.repeat(60)}`).includes('AAAA'));
});

test('.env files are scanned but their lines are never shown', () => {
    const dir = tree({ '.env': 'JWT_ALG="RS256"\n' });
    const out = scanCode([dir]);
    assert.equal(out.findings[0].rule, 'CODE_RSA_SIGNATURE');
    assert.match(out.findings[0].evidence, /line hidden: sensitive file/);
    assert.ok(!out.findings[0].evidence.includes('JWT_ALG'));
});

test('walks a tree, skips dependency folders and docs, groups by file', () => {
    const dir = tree({
        'src/auth.js': "sign(a, { algorithm: 'RS256' });\nverify(b, { algorithm: 'RS256' });\n",
        'node_modules/lib/x.js': 'crypto.publicEncrypt(k, b)\n',
        'README.md': 'RS256 in docs is not scanned\n',
        'Dockerfile': 'RUN ssh-keygen -t rsa -f /k\n',
    });
    const out = scanCode([dir]);
    const ids = out.findings.map((f) => f.rule).sort();
    assert.deepEqual(ids, ['CODE_RSA_KEYGEN', 'CODE_RSA_SIGNATURE']);
    assert.deepEqual(out.findings.find((f) => f.rule === 'CODE_RSA_SIGNATURE').locations, [1, 2]);
    assert.match(out.notes.join(' '), /Crypto-agility signal/);
});

test('exclude globs skip matching paths', () => {
    const dir = tree({ 'src/a.js': "x('RS256')\n", 'test/fixtures/keys.js': "x('RS256')\n", 'src/a.spec.js': "x('RS256')\n" });
    const out = scanCode([dir], { exclude: ['test/fixtures/**', '*.spec.js'] });
    assert.deepEqual(out.findings.map((f) => f.target.split('/').slice(1).join('/')), ['src/a.js']);
});

test('accepts a single file, and fails loudly on a missing path', () => {
    const dir = tree({ 'one.py': "alg = 'RS256'\n" });
    assert.equal(scanCode([join(dir, 'one.py')]).findings.length, 1);
    assert.throws(() => scanCode([join(dir, 'nope')]), /Path not found/);
});

test('binary files are skipped', () => {
    const dir = tree({ 'blob.js': "\u0000\u0001 RS256 'RS256'" });
    assert.equal(scanCode([dir]).findings.length, 0);
});

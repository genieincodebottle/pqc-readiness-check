// Source-code scanner: finds where code depends on RSA, elliptic curves, weak primitives,
// legacy TLS, committed private keys, and where post-quantum algorithms already appear.
// Pattern-based: it points you at lines to review, it does not prove how a key is used.
import { readdirSync, statSync, readFileSync } from 'node:fs';
import { join, relative, extname, basename } from 'node:path';

const CODE_EXT = new Set(['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.py', '.go', '.java', '.kt', '.kts', '.scala',
    '.cs', '.rb', '.php', '.rs', '.swift', '.c', '.cc', '.cpp', '.h', '.hpp', '.tf', '.hcl', '.yaml', '.yml', '.toml',
    '.conf', '.ini', '.properties', '.sh']);
const KEY_EXT = new Set(['.pem', '.key', '.p8']);
const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'out', 'vendor', '.next', 'coverage', '__pycache__',
    'venv', '.venv', 'env', 'target', '.terraform', '.gradle', '.idea', '.vscode', 'bower_components']);
const MAX_BYTES = 1_500_000;
const MAX_LINE = 2000;

// Order matters only for readability; every pattern is checked on every line.
export const PATTERNS = [
    { rule: 'CODE_PRIVATE_KEY', label: 'private key', re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/, keepComments: true, hideSnippet: true },
    { rule: 'CODE_PQC_PRESENT', label: 'post-quantum', re: /\bML-?KEM(?:-?\d+)?\b|\bmlkem\d*\b|X25519MLKEM768|\bML-?DSA(?:-?\d+)?\b|\bSLH-?DSA\b|\bkyber\d*\b|\bdilithium\d*\b/i },
    { rule: 'CODE_RSA_ENCRYPTION', label: 'RSA encryption', re: /\bpublicEncrypt\s*\(|\bprivateDecrypt\s*\(|RSA[-_]OAEP|RSA_PKCS1_OAEP_PADDING|padding\.OAEP\s*\(|PKCS1_OAEP|rsa\.Encrypt(?:OAEP|PKCS1v15)\s*\(|Cipher\.getInstance\(\s*"RSA/ },
    { rule: 'CODE_RSA_KEYGEN', label: 'RSA keygen', re: /generateKeyPair(?:Sync)?\s*\(\s*['"]rsa(?:-pss)?['"]|rsa\.generate_private_key\s*\(|\bRSA\.generate\s*\(|rsa\.GenerateKey\s*\(|KeyPairGenerator\.getInstance\(\s*"RSA"|ssh-keygen\s+-t\s+rsa\b/ },
    { rule: 'CODE_RSA_SIGNATURE', label: 'RSA signature', re: /['"`](?:RS|PS)(?:256|384|512)['"`]|['"]RSA-SHA(?:1|224|256|384|512)['"]|SHA(?:1|256|384|512)withRSA|\bpadding\.PSS\s*\(|rsa\.Sign(?:PKCS1v15|PSS)\s*\(|\bRSASSA-/ },
    { rule: 'CODE_EC_SIGNATURE', label: 'ECDSA/EdDSA signature', re: /['"`]ES(?:256|384|512)['"`]|['"`]EdDSA['"`]|\bEd25519\b|\bed25519\b|SHA(?:256|384|512)withECDSA|\bec\.ECDSA\s*\(|ecdsa\.Sign(?:ASN1)?\s*\(|generateKeyPair(?:Sync)?\s*\(\s*['"](?:ec|ed25519|ed448)['"]|\bec\.generate_private_key\s*\(|\becdsa\.GenerateKey\s*\(/ },
    { rule: 'CODE_ECDH', label: 'ECDH', re: /\bcreateECDH\s*\(|\bec\.ECDH\s*\(|KeyAgreement\.getInstance\(\s*"(?:ECDH|X25519|XDH)"|\bX25519PrivateKey\b|\bcrypto\.diffieHellman\s*\(|\becdh\.(?:P256|P384|X25519)\s*\(/ },
    { rule: 'CODE_SIGNED_URL', label: 'CDN signed URL', re: /cloudfront-signer|CloudFrontSigner|CloudFrontUrlSigner|\bgetSignedCookies\s*\(/ },
    { rule: 'CODE_WEAK_HASH', label: 'MD5/SHA-1', re: /createHash\(\s*['"](?:md5|sha1)['"]\s*\)|hashlib\.(?:md5|sha1)\s*\(|MessageDigest\.getInstance\(\s*"(?:MD5|SHA-?1)"|\bmd5\.New\s*\(|\bsha1\.New\s*\(|Digest::(?:MD5|SHA1)\b/ },
    { rule: 'CODE_WEAK_CIPHER', label: 'weak cipher', re: /createCipheriv\(\s*['"](?:des|des-ede3?(?:-cbc)?|rc4|bf-[a-z]+|aes-\d+-ecb)['"]|Cipher\.getInstance\(\s*"(?:DES|DESede|RC4|AES\/ECB)|\bDES3?\.new\s*\(|\bARC4\.new\s*\(|\bmodes\.ECB\s*\(|\bMODE_ECB\b/ },
    { rule: 'CODE_TLS_LEGACY', label: 'legacy TLS', re: /minVersion\s*:\s*['"]TLSv1(?:\.1)?['"]|secureProtocol\s*:\s*['"]TLSv1(?:_1)?_method['"]|ssl\.PROTOCOL_TLSv1(?:_1)?\b|MinVersion\s*:\s*tls\.VersionTLS1[01]\b|ssl_protocols[^;\n]*\bTLSv1(?:\.1)?\b(?!\.[23])/ },
];

const COMMENT_LINE = /^\s*(?:\/\/|#|\*|\/\*|<!--|--|;)/;

function* walk(dir, root, stats) {
    let entries;
    try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
        const p = join(dir, e.name);
        if (e.isDirectory()) {
            if (SKIP_DIRS.has(e.name)) { stats.skippedDirs += 1; continue; }
            yield* walk(p, root, stats);
        } else if (e.isFile()) {
            const ext = extname(e.name).toLowerCase();
            if (!CODE_EXT.has(ext) && !KEY_EXT.has(ext)) continue;
            if (/\.min\.(js|css)$/.test(e.name)) continue;
            let size;
            try { size = statSync(p).size; } catch { continue; }
            if (size > MAX_BYTES) { stats.skippedLarge += 1; continue; }
            yield { path: p, rel: relative(root, p).replace(/\\/g, '/'), keyFile: KEY_EXT.has(ext) };
        }
    }
}

/** Pure: scan one file's text. Returns [{rule, label, line, snippet}]. */
export function scanText(text, { keyFile = false } = {}) {
    const hits = [];
    const lines = text.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        if (line.length > MAX_LINE) continue;
        const isComment = COMMENT_LINE.test(line);
        for (const p of PATTERNS) {
            if (keyFile && p.rule !== 'CODE_PRIVATE_KEY') continue;
            if (isComment && !p.keepComments) continue;
            if (!p.re.test(line)) continue;
            // A line naming the hybrid group is post-quantum, not classical ECDH or EdDSA.
            if ((p.rule === 'CODE_ECDH' || p.rule === 'CODE_EC_SIGNATURE') && /MLKEM|ML-KEM/i.test(line)) continue;
            hits.push({ rule: p.rule, label: p.label, line: i + 1, snippet: p.hideSnippet ? '(key material hidden)' : line.trim().slice(0, 160) });
        }
    }
    return hits;
}

export function scanCode(dirs) {
    const out = { findings: [], inventory: [], notes: [] };
    const stats = { files: 0, skippedDirs: 0, skippedLarge: 0 };
    const classicalFiles = new Set();
    for (const dir of dirs) {
        for (const f of walk(dir, dir, stats)) {
            let text;
            try { text = readFileSync(f.path, 'utf8'); } catch { continue; }
            stats.files += 1;
            const hits = scanText(text, { keyFile: f.keyFile });
            if (!hits.length) continue;
            const byRule = new Map();
            for (const h of hits) {
                if (!byRule.has(h.rule)) byRule.set(h.rule, []);
                byRule.get(h.rule).push(h);
                if (!['CODE_PQC_PRESENT', 'CODE_PRIVATE_KEY'].includes(h.rule)) classicalFiles.add(f.rel);
            }
            for (const [rule, list] of byRule) {
                const first = list[0];
                out.findings.push({
                    rule, target: `${basename(dir)}/${f.rel}`, source: 'code',
                    evidence: `${list.length} line(s), first at line ${first.line}: ${first.snippet}`,
                    locations: list.map((h) => h.line),
                });
            }
            out.inventory.push({ asset: `${basename(dir)}/${f.rel}`, kind: 'code', algorithms: [...new Set(hits.map((h) => h.label))] });
        }
    }
    out.notes.push(`Scanned ${stats.files} files; skipped ${stats.skippedDirs} dependency/build folders and ${stats.skippedLarge} files over 1.5 MB. Comment-only lines are ignored except for private keys.`);
    if (classicalFiles.size) out.notes.push(`Crypto-agility signal: algorithm names appear directly in ${classicalFiles.size} file(s). Moving them behind one crypto layer makes the next migration a configuration change.`);
    return out;
}

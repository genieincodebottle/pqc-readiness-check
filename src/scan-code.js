// Source-code scanner: finds where code depends on RSA, elliptic curves, weak primitives,
// legacy TLS, committed private keys, and where post-quantum algorithms already appear.
// Pattern-based: it points you at lines to review, it does not prove how a key is used.
import { readdirSync, statSync, readFileSync, existsSync } from 'node:fs';
import { join, relative, extname, basename, dirname, resolve, sep, isAbsolute } from 'node:path';
import { manifestKind, scanManifest } from './scan-deps.js';
import { globMatch, cutAtAny } from './text.js';

const CODE_EXT = new Set(['.js', '.mjs', '.cjs', '.ts', '.tsx', '.mts', '.cts', '.jsx', '.py', '.go', '.java', '.kt', '.kts', '.scala',
    '.cs', '.rb', '.php', '.rs', '.swift', '.c', '.cc', '.cpp', '.h', '.hpp', '.tf', '.hcl', '.yaml', '.yml', '.toml',
    '.conf', '.ini', '.properties', '.sh', '.ps1']);
const KEY_EXT = new Set(['.pem', '.key', '.p8']);
const SENSITIVE_NAME = /^(\.env(\..+)?|.*\.env)$/i; // .env, .env.production, prod.env: scanned, never quoted
const EXTRA_NAMES = new Set(['dockerfile', 'containerfile']);
const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'out', 'vendor', '.next', 'coverage', '__pycache__',
    'venv', '.venv', 'target', '.terraform', '.gradle', '.idea', '.vscode', 'bower_components', '.svn', '.hg']);
const MAX_BYTES = 1_500_000;
const MAX_LINE = 2000;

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
    // ssl_protocols lines are checked by `test` in two plain steps: a single regex for them was
    // quadratic on lines that repeat "ssl_protocols".
    { rule: 'CODE_TLS_LEGACY', label: 'legacy TLS', re: /minVersion\s*:\s*['"]TLSv1(?:\.1)?['"]|secureProtocol\s*:\s*['"]TLSv1(?:_1)?_method['"]|ssl\.PROTOCOL_TLSv1(?:_1)?\b|MinVersion\s*:\s*tls\.VersionTLS1[01]\b/,
        test: (line) => { const i = line.indexOf('ssl_protocols'); return i >= 0 && /\bTLSv1(?:\.1)?\b(?!\.[23])/.test(cutAtAny(line.slice(i), ';\n')); } },
];

const COMMENT_LINE = /^\s*(?:\/\/|#|\*|\/\*|<!--|--|;)/;

/** Shorten a code line for the report and hide long string literals and tokens that may be secrets. */
export function redactSnippet(line) {
    return line.trim()
        // Credentials in URLs and command lines: user:pass@host, curl -u user:pass, ssh-keygen -N/-P,
        // --password/--passphrase, and password/secret/token/key = value. Short ones count too.
        .replace(/:\/\/[^/\s:@]{1,200}:[^@\s/]{1,200}@/g, '://<redacted>@')
        .replace(/(\s-u\s+)[^\s:]{1,200}:\S{1,200}/g, '$1<redacted>')
        .replace(/(\s(?:-N|-P|--password|--passphrase|--pass)[\s=]+)(?:'[^']{0,200}'|"[^"]{0,200}"|\S{1,200})/g, '$1<redacted>')
        .replace(/\b((?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)["']?\s{0,5}[:=]\s{0,5})(?:'[^']{0,200}'|"[^"]{0,200}"|[^\s,;)]{1,200})/gi, '$1<redacted>')
        .replace(/(['"`])((?:(?!\1).){24,})\1/g, (m, q) => `${q}<redacted>${q}`)
        .replace(/\b[A-Za-z0-9+/_-]{40,}={0,2}/g, '<redacted>')
        .slice(0, 160);
}

/** Pure: scan one file's text. Returns [{rule, label, line, snippet}]. */
export function scanText(text, { keyFile = false, sensitive = false } = {}) {
    const hits = [];
    const lines = String(text).split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        if (line.length > MAX_LINE) continue;
        const isComment = COMMENT_LINE.test(line);
        for (const p of PATTERNS) {
            if (keyFile && p.rule !== 'CODE_PRIVATE_KEY') continue;
            if (isComment && !p.keepComments) continue;
            if (!p.re.test(line) && !(p.test && p.test(line))) continue;
            // A line naming the hybrid group is post-quantum, not classical ECDH or EdDSA.
            if ((p.rule === 'CODE_ECDH' || p.rule === 'CODE_EC_SIGNATURE') && /MLKEM|ML-KEM/i.test(line)) continue;
            const snippet = p.hideSnippet ? '(key material hidden)' : sensitive ? '(line hidden: sensitive file)' : redactSnippet(line);
            hits.push({ rule: p.rule, label: p.label, line: i + 1, snippet });
        }
    }
    return hits;
}

/**
 * --exclude glob: * within a path segment, ** across segments, matched against any run of whole
 * segments (so "fixtures" and "test/fixtures/**" both work). No regular expression is built from
 * the pattern, so no pattern can make matching slow.
 */
export function excludeMatcher(glob) {
    let g = String(glob).replace(/\\/g, '/').replace(/^\.\//, '');
    while (g.endsWith('/')) g = g.slice(0, -1);
    const forms = [g, `**/${g}`, `${g}/**`, `**/${g}/**`];
    return (rel) => forms.some((p) => globMatch(p, rel, { slashStops: true }));
}

/** File bytes to text: UTF-16 files (with a byte-order mark) are decoded, not dropped as binary. */
function decodeText(buf) {
    if (buf[0] === 0xff && buf[1] === 0xfe) return buf.subarray(2).toString('utf16le');
    if (buf[0] === 0xfe && buf[1] === 0xff) return Buffer.from(buf.subarray(2)).swap16().toString('utf16le');
    return buf.toString('utf8');
}

function classify(name) {
    const ext = extname(name).toLowerCase();
    const lower = name.toLowerCase();
    if (KEY_EXT.has(ext)) return { keyFile: true, sensitive: false };
    if (SENSITIVE_NAME.test(name)) return { keyFile: false, sensitive: true };
    if (manifestKind(name)) return { keyFile: false, sensitive: false, manifest: true };
    if (CODE_EXT.has(ext) || EXTRA_NAMES.has(lower) || lower.startsWith('dockerfile.')) return { keyFile: false, sensitive: false };
    return null;
}

function* walk(dir, root, stats, excludes) {
    let entries;
    try { entries = readdirSync(dir, { withFileTypes: true }); } catch { stats.unreadable += 1; return; }
    for (const e of entries) {
        const p = join(dir, e.name);
        const rel = relative(root, p).replace(/\\/g, '/');
        if (excludes.some((match) => match(rel))) { stats.excluded += 1; continue; }
        if (e.isDirectory()) {
            // "env" is skipped only when it really is a Python virtual environment; config/env/ is source.
            const skip = SKIP_DIRS.has(e.name) || (e.name === 'env' && existsSync(join(p, 'pyvenv.cfg')));
            if (skip) { stats.skippedDirs += 1; stats.skippedNames.add(e.name); continue; }
            yield* walk(p, root, stats, excludes);
        } else if (e.isFile()) { // symlinks are not followed, which also avoids loops
            const kind = classify(e.name);
            if (!kind || /\.min\.(js|css)$/.test(e.name)) continue;
            let size;
            try { size = statSync(p).size; } catch { continue; }
            if (size > MAX_BYTES) { stats.skippedLarge += 1; continue; }
            yield { path: p, rel, ...kind };
        }
    }
}

/**
 * Scan directories or single files. Options: { exclude: ['test/fixtures/**', '*.spec.js'] }.
 * Throws if a path does not exist, so a typo never reports "no findings".
 */
export function scanCode(paths, { exclude = [] } = {}) {
    const out = { findings: [], inventory: [], notes: [] };
    const stats = { files: 0, skippedDirs: 0, skippedNames: new Set(), skippedLarge: 0, excluded: 0, unreadable: 0, binary: 0 };
    const excludes = exclude.map(excludeMatcher);
    const classicalFiles = new Set();
    const list = Array.isArray(paths) ? paths : [paths];
    for (const input of list) {
        const abs = resolve(String(input));
        if (!existsSync(abs)) throw new Error(`Path not found: ${input}`);
        const isFile = statSync(abs).isFile();
        const root = isFile ? dirname(abs) : abs;
        const prefix = basename(root);
        const files = isFile
            ? [{ path: abs, rel: basename(abs), ...(classify(basename(abs)) || { keyFile: false, sensitive: false }) }]
            : walk(abs, abs, stats, excludes);
        for (const f of files) {
            let text;
            try { text = decodeText(readFileSync(f.path)); } catch { stats.unreadable += 1; continue; }
            if (text.includes('\u0000')) { stats.binary += 1; continue; } // binary
            stats.files += 1;
            const name = basename(f.path);
            // Manifests get the dependency scan; Dockerfiles also get the code patterns (ssh-keygen -t rsa, ...).
            const hits = f.manifest
                ? [...scanManifest(name, text), ...(/docker|container/i.test(name) ? scanText(text, f) : [])]
                : scanText(text, f);
            if (!hits.length) continue;
            // Path from the working folder, with forward slashes: the same on a laptop and in CI, so
            // fingerprints, .pqcignore patterns and baselines match. Files outside the working folder
            // keep "<folder>/<path>" for readability.
            const file = relative(process.cwd(), f.path).split(sep).join('/');
            const target = file && !file.startsWith('../') && !isAbsolute(file) ? file : `${prefix}/${f.rel}`;
            const byRule = new Map();
            for (const h of hits) {
                if (!byRule.has(h.rule)) byRule.set(h.rule, []);
                byRule.get(h.rule).push(h);
                if (!['CODE_PQC_PRESENT', 'CODE_PRIVATE_KEY'].includes(h.rule)) classicalFiles.add(target);
            }
            for (const [rule, hs] of byRule) {
                const first = hs[0];
                out.findings.push({ rule, target, file, source: 'code', evidence: `${hs.length} line(s), first at line ${first.line}: ${first.snippet}`, locations: hs.map((h) => h.line) });
            }
            out.inventory.push({ asset: target, kind: 'code', algorithms: [...new Set(hits.map((h) => h.label))] });
        }
    }
    const names = [...stats.skippedNames].sort().slice(0, 12).join(', ');
    out.notes.push(`Scanned ${stats.files} file(s); skipped ${stats.skippedDirs} dependency/build folder(s)${names ? ` (${names})` : ''}, ${stats.skippedLarge} file(s) over 1.5 MB, ${stats.excluded} excluded path(s)${stats.binary ? `, ${stats.binary} binary file(s)` : ''}${stats.unreadable ? `, ${stats.unreadable} unreadable` : ''}. Comment-only lines are ignored except for private keys; .env files are scanned but their lines are never shown.`);
    if (classicalFiles.size) out.notes.push(`Crypto-agility signal: algorithm names appear directly in ${classicalFiles.size} file(s). Moving them behind one crypto layer makes the next migration a configuration change.`);
    return out;
}

// Dependency and container scan, used by scanCode for manifest files.
//  - Libraries that only offer RSA/ECC public-key crypto, and libraries that offer post-quantum algorithms.
//  - Dockerfile base images whose OpenSSL cannot do ML-KEM.
// Pattern-based on manifest text, so it works without installing anything. Only real
// dependency declarations are read (not descriptions, scripts or feature lists).

// Exact package names per ecosystem, written in normalised form (see norm). Kept small and
// specific to avoid noise: a general-purpose library that merely CAN do PQC is not listed.
import { cutAt, stripHashComment, keyValue } from './text.js';

const CLASSICAL = {
    npm: ['node-rsa', 'jsrsasign', 'node-forge', 'elliptic', 'secp256k1', 'tweetnacl', 'keypair', 'ursa', 'eccrypto'],
    pypi: ['rsa', 'ecdsa', 'pycryptodome', 'pycryptodomex', 'pycrypto', 'm2crypto', 'pynacl', 'starkbank-ecdsa'],
    go: ['github.com/btcsuite/btcd/btcec', 'github.com/decred/dcrd/dcrec/secp256k1'],
    cargo: ['rsa', 'p256', 'p384', 'k256', 'ed25519-dalek', 'x25519-dalek', 'secp256k1'],
    maven: ['jsch'],
    gem: ['rbnacl', 'ed25519', 'ecdsa'],
    composer: ['phpseclib/phpseclib', 'paragonie/sodium_compat'],
};
const PQC = {
    npm: ['@noble/post-quantum', 'mlkem', 'crystals-kyber', 'crystals-kyber-js', 'liboqs-node', '@oqs/liboqs-js', 'pqc-kyber', 'dilithium-crystals'],
    pypi: ['liboqs-python', 'oqs', 'pqcrypto', 'kyber-py', 'dilithium-py', 'quantcrypt'],
    go: ['github.com/cloudflare/circl', 'filippo.io/mlkem768', 'github.com/open-quantum-safe/liboqs-go'],
    cargo: ['ml-kem', 'ml-dsa', 'slh-dsa', 'pqcrypto', 'oqs', 'pqc-kyber', 'libcrux-ml-kem'],
    maven: ['liboqs-java'],
    gem: [],
    composer: [],
};

// Package-name equivalence per ecosystem: PyPI (PEP 503) and Cargo treat - _ . alike.
const norm = (eco, n) => {
    const s = String(n).trim().toLowerCase();
    if (eco === 'pypi') return s.replace(/[-_.]+/g, '-');
    if (eco === 'cargo') return s.replace(/_/g, '-');
    return s;
};

const MANIFESTS = [
    { re: /^package\.json$/i, eco: 'npm', kind: 'json-deps' },
    { re: /^(requirements[^/]*\.txt|constraints\.txt)$/i, eco: 'pypi', kind: 'requirements' },
    { re: /^pyproject\.toml$/i, eco: 'pypi', kind: 'pyproject' },
    { re: /^Pipfile$/i, eco: 'pypi', kind: 'pipfile' },
    { re: /^setup\.cfg$/i, eco: 'pypi', kind: 'setup-cfg' },
    { re: /^go\.mod$/i, eco: 'go', kind: 'go-mod' },
    { re: /^Cargo\.toml$/i, eco: 'cargo', kind: 'cargo' },
    { re: /^pom\.xml$/i, eco: 'maven', kind: 'xml-artifact' },
    { re: /^build\.gradle(\.kts)?$/i, eco: 'maven', kind: 'gradle' },
    { re: /^Gemfile$/i, eco: 'gem', kind: 'gemfile' },
    { re: /^composer\.json$/i, eco: 'composer', kind: 'json-deps' },
];

export function manifestKind(name) {
    if (/^(dockerfile|containerfile)(\..+)?$/i.test(name) || /\.dockerfile$/i.test(name)) return { eco: 'docker', kind: 'docker' };
    return MANIFESTS.find((m) => m.re.test(name)) || null;
}

// ---------------------------------------------------------------- Dockerfiles

// Base images with a known system OpenSSL older than 3.5 (no ML-KEM). Only these are flagged;
// unknown images and floating tags such as ubuntu:latest are skipped rather than guessed.
const CODENAMES = {
    focal: ['Ubuntu 20.04', 'OpenSSL 1.1.1'], jammy: ['Ubuntu 22.04', 'OpenSSL 3.0'], noble: ['Ubuntu 24.04', 'OpenSSL 3.0'],
    buster: ['Debian 10', 'OpenSSL 1.1.1'], bullseye: ['Debian 11', 'OpenSSL 1.1.1'], bookworm: ['Debian 12', 'OpenSSL 3.0'],
};
const NUMERIC = { ubuntu: { '20.04': 'focal', '22.04': 'jammy', '24.04': 'noble' }, debian: { 10: 'buster', 11: 'bullseye', 12: 'bookworm' } };

/** Pure: "registry:5000/team/node:20-bookworm@sha256:..." -> { name: 'node', tag: '20-bookworm' }. */
export function parseImage(image) {
    const ref = String(image).replace(/@sha256:[0-9a-f]+$/i, '');
    const slash = ref.lastIndexOf('/');
    const last = ref.slice(slash + 1);
    const colon = last.indexOf(':');
    return { name: (colon < 0 ? last : last.slice(0, colon)).toLowerCase(), tag: (colon < 0 ? 'latest' : last.slice(colon + 1)).toLowerCase() };
}

/** Pure: "node:22-bookworm-slim" -> 'bookworm'; "ubuntu:22.04" -> 'jammy'; "debian:12.5-slim" -> 'bookworm'; unknown -> null. */
export function baseCodename(image) {
    const { name, tag } = parseImage(image);
    const first = tag.split('-')[0];
    if (name === 'ubuntu') return NUMERIC.ubuntu[first] || (CODENAMES[first] ? first : null);
    if (name === 'debian') return NUMERIC.debian[first.split('.')[0]] || (CODENAMES[first] ? first : null);
    return tag.split(/[-.]/).find((t) => CODENAMES[t]) || null;
}

/**
 * Pure: official Node.js binaries bundle their own OpenSSL, so for node images the Node version
 * decides, not the distribution. Node 22.20 and later (and 24.x) bundle OpenSSL 3.5; older lines do not.
 * Returns a reason string when the image's Node cannot do ML-KEM, else null.
 */
export function nodeImageProblem(image) {
    const { name, tag } = parseImage(image);
    if (name !== 'node') return null;
    const m = /^(\d+)(?:\.(\d+))?/.exec(tag);
    if (!m) return null; // lts, current, latest, alpine: floating, so not guessed
    const major = Number(m[1]), minor = m[2] === undefined ? null : Number(m[2]);
    if (major < 22) return `Node ${major} bundles OpenSSL older than 3.5`;
    if (major === 22 && minor !== null && minor < 20) return `Node 22.${minor} bundles OpenSSL older than 3.5 (22.20 and later bundle 3.5)`;
    return null;
}

function scanDocker(text) {
    const hits = [];
    text.split(/\r?\n/).forEach((line, i) => {
        const m = /^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)/i.exec(line);
        if (!m || m[1].includes('$') || /^scratch$/i.test(m[1])) return; // ARG-based images cannot be resolved statically
        const nodeIssue = nodeImageProblem(m[1]);
        if (nodeIssue) { hits.push({ rule: 'DOCKER_BASE_NO_MLKEM', label: 'base image', line: i + 1, snippet: `FROM ${m[1]} (${nodeIssue})` }); return; }
        if (parseImage(m[1]).name === 'node') return; // Node uses its bundled OpenSSL, not the distribution's
        const code = baseCodename(m[1]);
        if (code) hits.push({ rule: 'DOCKER_BASE_NO_MLKEM', label: 'base image', line: i + 1, snippet: `FROM ${m[1]} (${CODENAMES[code][0]}, ${CODENAMES[code][1]})` });
    });
    return hits;
}

// ---------------------------------------------------------------- manifests

const specName = (spec) => (/^\s*["']?([A-Za-z0-9][A-Za-z0-9_.-]*)/.exec(spec) || [])[1] || null;
const quoted = (s) => [...String(s).matchAll(/["']([^"']+)["']/g)].map((x) => x[1]);

/** Text with quoted strings removed, to find brackets that are syntax rather than data. */
const unquoted = (s) => String(s).replace(/"[^"]*"|'[^']*'/g, '');

/** XML with comments blanked out, keeping every newline so line numbers stay right. Linear. */
function stripXmlComments(text) {
    let out = '', pos = 0;
    for (;;) {
        const start = text.indexOf('<!--', pos);
        if (start < 0) return out + text.slice(pos);
        const end = text.indexOf('-->', start + 4);
        const stop = end < 0 ? text.length : end + 3;
        out += text.slice(pos, start) + text.slice(start, stop).replace(/[^\n]/g, '');
        pos = stop;
        if (end < 0) return out;
    }
}

/** Collect "name -> first line" for the dependencies a manifest declares. */
function declared(text, m) {
    const found = new Map();
    const lines = text.split(/\r?\n/);
    const put = (name, line) => { if (!name) return; const k = norm(m.eco, name); if (!found.has(k)) found.set(k, line); };

    if (m.kind === 'json-deps') {
        let j;
        try { j = JSON.parse(text); } catch { return found; }
        for (const k of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies', 'require', 'require-dev']) {
            const deps = j && typeof j[k] === 'object' && j[k] !== null ? j[k] : {};
            // Line numbers are looked up later, only for the few packages that match (0 = not yet).
            for (const n of Object.keys(deps)) put(n, 0);
        }
    } else if (m.kind === 'requirements') {
        lines.forEach((l, i) => { if (!/^\s*(#|-)/.test(l)) put(specName(l), i + 1); });
    } else if (m.kind === 'gemfile') {
        lines.forEach((l, i) => { const x = /^\s*gem\s+['"]([^'"]+)['"]/.exec(l); if (x) put(x[1], i + 1); });
    } else if (m.kind === 'xml-artifact') {
        // Commented-out dependencies (<!-- ... -->) are not dependencies.
        stripXmlComments(text).split(/\r?\n/).forEach((l, i) => { const x = /<artifactId>\s*([^<\s]+)\s*<\/artifactId>/.exec(l); if (x) put(x[1], i + 1); });
    } else if (m.kind === 'gradle') {
        // implementation 'group:artifact:version' or ("group:artifact:version")
        lines.forEach((l, i) => {
            if (/^\s*(\/\/|\/\*|\*)/.test(l)) return; // commented out
            for (const q of quoted(l)) { const p = q.split(':'); if (p.length >= 2) put(p[1], i + 1); }
        });
    } else if (m.kind === 'go-mod') {
        let inRequire = false;
        lines.forEach((l, i) => {
            const t = cutAt(l, '//').trim();
            if (/^require\s*\($/.test(t)) { inRequire = true; return; }
            if (inRequire && t === ')') { inRequire = false; return; }
            const x = inRequire ? /^(\S+)\s+v\S+/.exec(t) : /^require\s+(\S+)\s+v\S+/.exec(t);
            if (x) put(x[1], i + 1);
        });
    } else if (m.kind === 'cargo') {
        // [dependencies], [dev-dependencies], [build-dependencies], [target.'cfg'.dependencies]: keys are crates.
        // [dependencies.NAME] (table form): the header names the crate.
        let section = '';
        lines.forEach((l, i) => {
            const t = cutAt(l, '#').trim();
            const h = /^\[(.+)\]$/.exec(t);
            if (h) {
                section = h[1].trim();
                const table = /(?:^|\.)(?:dev-|build-)?dependencies\.([A-Za-z0-9_-]+)$/.exec(section);
                if (table) put(table[1], i + 1);
                return;
            }
            if (/(?:^|\.)(?:dev-|build-)?dependencies$/.test(section)) { const x = /^([A-Za-z0-9_-]+)\s*=/.exec(t); if (x) put(x[1], i + 1); }
        });
    } else if (m.kind === 'pipfile') {
        let section = '';
        lines.forEach((l, i) => {
            const t = cutAt(l, '#').trim();
            const h = /^\[(.+)\]$/.exec(t);
            if (h) { section = h[1]; return; }
            if (/^(packages|dev-packages)$/.test(section)) { const x = /^["']?([A-Za-z0-9_.-]+)["']?\s*=/.exec(t); if (x) put(x[1], i + 1); }
        });
    } else if (m.kind === 'setup-cfg') {
        let inList = false;
        lines.forEach((l, i) => {
            if (/^\s*(install_requires|tests_require|setup_requires)\s*=/.test(l)) { inList = true; put(specName(l.split('=').slice(1).join('=')), i + 1); return; }
            if (inList && /^\s+\S/.test(l)) put(specName(l), i + 1);
            else if (inList && l.trim()) inList = false;
        });
    } else if (m.kind === 'pyproject') {
        // PEP 621 [project] dependencies = [...], [project.optional-dependencies] / [dependency-groups]
        // name = [...], Poetry [tool.poetry.*dependencies] name = "...". Arrays may span lines.
        let section = '', arrayOpen = false;
        lines.forEach((l, i) => {
            const t = stripHashComment(l).trim();
            // The array ends at a "]" outside quotes; "requests[security]>=2" has brackets inside quotes.
            if (arrayOpen) { for (const q of quoted(t)) put(specName(q), i + 1); if (unquoted(t).includes(']')) arrayOpen = false; return; }
            const h = /^\[(.+)\]$/.exec(t);
            if (h) { section = h[1].trim(); return; }
            const kv = keyValue(t, /^["']?([A-Za-z0-9_.-]+)["']?\s*=/);
            if (!kv) return;
            const key = kv.m[1], value = kv.value;
            const depArray = (section === 'project' && key === 'dependencies') || /^(project\.optional-dependencies|dependency-groups|tool\.pdm\.dev-dependencies)$/.test(section);
            if (depArray && value.startsWith('[')) { for (const q of quoted(value)) put(specName(q), i + 1); arrayOpen = !unquoted(value).includes(']'); return; }
            if (/^tool\.poetry\.(.+\.)?(dev-)?dependencies$/.test(section) && key.toLowerCase() !== 'python') put(key, i + 1);
        });
    }
    return found;
}

/** Pure: scan one manifest's text. Returns hits shaped like scanText's. */
export function scanManifest(name, rawText) {
    const m = manifestKind(name);
    if (!m) return [];
    const text = String(rawText ?? '').replace(/^﻿/, '');
    if (m.kind === 'docker') return scanDocker(text);
    const found = declared(text, m);
    const hits = [];
    // Go modules match by path prefix (github.com/x/y matches github.com/x/y/v2); others by exact name.
    const has = (pkg) => (found.has(pkg) ? pkg : m.eco === 'go' ? [...found.keys()].find((k) => k.startsWith(`${pkg}/`)) : undefined);
    // JSON manifests record line 0; find the real line only for packages that matched.
    const lineOf = (k) => found.get(k) || (text.split(/\r?\n/).findIndex((l) => l.toLowerCase().includes(`"${k}"`)) + 1) || 1;
    for (const [list, rule, label] of [[CLASSICAL, 'DEP_CLASSICAL_CRYPTO_LIB', 'classical crypto library'], [PQC, 'DEP_PQC_LIB', 'post-quantum library']]) {
        for (const pkg of list[m.eco] || []) {
            const k = has(norm(m.eco, pkg));
            if (k) hits.push({ rule, label, line: lineOf(k), snippet: `${m.eco} package ${k}` });
        }
    }
    if (m.eco === 'go') {
        const v = /^go\s+1\.(\d+)/m.exec(text);
        if (v && Number(v[1]) >= 24) hits.push({ rule: 'DEP_PQC_LIB', label: 'post-quantum library', line: text.split(/\r?\n/).findIndex((l) => /^go\s+1\./.test(l)) + 1, snippet: `Go 1.${v[1]} standard library includes crypto/mlkem` });
    }
    return hits;
}

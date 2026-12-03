# Post-quantum readiness report

Generated 2026-12-03T16:59:40.284Z by pqc-readiness-check 0.2.3 (Node 22.23.4, OpenSSL 3.5.9).
Scanned: code in sample-app; nginx config.

## Summary

Highest severity: **CRITICAL**. 7 finding(s) to act on, 0 already in good shape.

| Critical | High | Medium | Low | Info |
|---|---|---|---|---|
| 2 | 1 | 2 | 2 | 0 |

## What breaks under each scenario

Recorded data exposed means traffic or data copied today could be read later (harvest now, decrypt later). Forgery or impersonation needs the break at the moment of attack.

| Scenario | Findings affected | Recorded data exposed | Forgery or impersonation |
|---|---|---|---|
| A large quantum computer (Shor) breaks RSA and elliptic curves | 6 | 3 | 3 |
| A practical classical factoring break (RSA only) | 4 | 2 | 2 |
| A practical classical discrete-logarithm break (elliptic curves only) | 1 | 0 | 1 |
| Already weak today, no breakthrough needed | 1 | 0 | 1 |

## Mosca's rule (planning inputs)

Data must stay secret for **10** years (x) and migration takes **3** years (y), so x + y = 13. The planning horizon is **2035**, 9 years away (NIST IR 8547 disallows quantum-vulnerable algorithms after 2035). x + y is longer, so findings that expose recorded data were raised one severity level. Change these with --shelf-life, --migration and --horizon.

## Mitigation plan

### 1. [CRITICAL] nginx ssl_ciphers includes RSA key-transport suites

Effort: low. Affects 1 target(s): `nginx: server example.com www.example.com origin.example.com`.

- **Now**: Keep only ECDHE suites for TLS 1.2 (TLS 1.3 suites are always forward secret).

### 2. [CRITICAL] Code encrypts or wraps keys with RSA

Effort: medium. Affects 1 target(s): `sample-app/auth.js`.

- **Next**: Use ML-KEM (or a hybrid KEM) for key establishment, and symmetric AES-256 for the data itself.

### 3. [HIGH] nginx is built with OpenSSL older than 3.5, so it cannot offer ML-KEM

Effort: high. Affects 1 target(s): `nginx: OpenSSL 3.0.2`.

- **Next**: Run nginx linked to OpenSSL 3.5 or later (for example a distribution release that ships it).
- **Next**: If a CDN connects to this server, check what the CDN offers first: docs/ORIGIN_PROBE.md. Upgrading does not help if the CDN only offers classical groups.

### 4. [MEDIUM] Code generates RSA keys

Effort: medium. Affects 1 target(s): `sample-app/keys.py`.

- **Next**: Generate ECDSA or Ed25519 keys now, and plan ML-DSA or ML-KEM keys. Keep the algorithm in configuration, not code.

### 5. [MEDIUM] Code signs or verifies with RSA (for example RS256, PS256, RSA-SHA256)

Effort: medium. Affects 1 target(s): `sample-app/auth.js`.

- **Next**: Sign with ES256 or EdDSA now, ML-DSA later. Record the algorithm and key id with every signature.

### 6. [LOW] Code uses MD5 or SHA-1

Effort: low. Affects 1 target(s): `sample-app/auth.js`.

- **Next**: Use SHA-256 or SHA-384 for anything security-related.

### 7. [LOW] Code signs or verifies with ECDSA or EdDSA

Effort: medium. Affects 1 target(s): `sample-app/keys.py`.

- **Planned**: Plan ML-DSA, and keep the algorithm name in configuration so it can change.

## Findings

### [CRITICAL] Code encrypts or wraps keys with RSA

- **Target**: `sample-app/auth.js`
- **Evidence**: 1 line(s), first at line 10: return crypto.publicEncrypt({ key: publicKey, padding: crypto.constants.RSA\_PKCS1\_OAEP\_PADDING }, dataKey);
- **Why it matters**: Data or keys encrypted this way can be decrypted later, including copies taken today.
- **Broken by**: quantum computer, factoring break
- **Note**: Raised one level by Mosca's rule: shelf life 10 + migration 3 = 13 years, more than the 9 years to 2035.
- **Fingerprint**: `5438f449f59cb6cd` (to suppress it, add `fp:5438f449f59cb6cd` to .pqcignore)

### [CRITICAL] nginx ssl_ciphers includes RSA key-transport suites

- **Target**: `nginx: server example.com www.example.com origin.example.com`
- **Evidence**: ssl\_ciphers "HIGH:!aNULL:!MD5" (nginx default) allows RSA key transport via HIGH. Confirm with: pqc-check hosts &lt;host&gt;
- **Why it matters**: Clients that pick these suites have no forward secrecy.
- **Broken by**: quantum computer, factoring break
- **Note**: Raised one level by Mosca's rule: shelf life 10 + migration 3 = 13 years, more than the 9 years to 2035.
- **Fingerprint**: `777d72614988193a` (to suppress it, add `fp:777d72614988193a` to .pqcignore)

### [HIGH] nginx is built with OpenSSL older than 3.5, so it cannot offer ML-KEM

- **Target**: `nginx: OpenSSL 3.0.2`
- **Evidence**: nginx uses OpenSSL 3.0.2; ML-KEM needs 3.5 or later.
- **Why it matters**: Connections to this server use classical key exchange only, whatever the client offers.
- **Broken by**: quantum computer
- **Note**: Raised one level by Mosca's rule: shelf life 10 + migration 3 = 13 years, more than the 9 years to 2035.
- **Fingerprint**: `8304b60f95b6380f` (to suppress it, add `fp:8304b60f95b6380f` to .pqcignore)

### [MEDIUM] Code generates RSA keys

- **Target**: `sample-app/keys.py`
- **Evidence**: 1 line(s), first at line 5: return rsa.generate\_private\_key(public\_exponent=65537, key\_size=2048)
- **Why it matters**: New RSA keys extend your dependency on RSA.
- **Broken by**: quantum computer, factoring break
- **Fingerprint**: `7f27fd6513537fd6` (to suppress it, add `fp:7f27fd6513537fd6` to .pqcignore)

### [MEDIUM] Code signs or verifies with RSA (for example RS256, PS256, RSA-SHA256)

- **Target**: `sample-app/auth.js`
- **Evidence**: 1 line(s), first at line 6: return jwt.sign({ sub: user.id }, privateKey, { algorithm: 'RS256', expiresIn: '1h' });
- **Why it matters**: Tokens or documents can be forged after a factoring or quantum break. If you only verify a third party's RSA tokens, add a second check that does not rely on that signature alone.
- **Broken by**: quantum computer, factoring break
- **Fingerprint**: `fd1dc9cf5d77dbfe` (to suppress it, add `fp:fd1dc9cf5d77dbfe` to .pqcignore)

### [LOW] Code signs or verifies with ECDSA or EdDSA

- **Target**: `sample-app/keys.py`
- **Evidence**: 1 line(s), first at line 8: return ec.generate\_private\_key(ec.SECP256R1())
- **Why it matters**: Safe against a factoring break; vulnerable to a quantum computer or discrete-log break.
- **Broken by**: quantum computer, discrete-log break
- **Fingerprint**: `bb7a4ce037fb3d73` (to suppress it, add `fp:bb7a4ce037fb3d73` to .pqcignore)

### [LOW] Code uses MD5 or SHA-1

- **Target**: `sample-app/auth.js`
- **Evidence**: 1 line(s), first at line 14: return crypto.createHash('md5').update(parts.join('\|')).digest('hex');
- **Why it matters**: Broken for collision resistance. Fine for non-security checksums and HMAC-SHA1 in TOTP; review each use.
- **Broken by**: already weak today
- **Fingerprint**: `87706e66479e7c32` (to suppress it, add `fp:87706e66479e7c32` to .pqcignore)

## Inventory

### code

| asset | algorithms |
|---|---|
| sample-app/auth.js | \["RSA signature","RSA encryption","MD5/SHA-1"\] |
| sample-app/keys.py | \["RSA keygen","ECDSA/EdDSA signature"\] |

### nginx-server

| asset | protocols | protocolsFrom | ciphers | ciphersFrom | groups |
|---|---|---|---|---|---|
| nginx: server example.com www.example.com origin.example.com | TLSv1.2 TLSv1.3 | server | HIGH:!aNULL:!MD5 | nginx default | (OpenSSL default) |

## Notes and limits

- Scanned 2 file(s); skipped 0 dependency/build folder(s), 0 file(s) over 1.5 MB, 0 excluded path(s). Comment-only lines are ignored except for private keys; .env files are scanned but their lines are never shown.
- Crypto-agility signal: algorithm names appear directly in 2 file(s). Moving them behind one crypto layer makes the next migration a configuration change.
- nginx: the http-level ssl\_protocols "TLSv1 TLSv1.1 TLSv1.2 TLSv1.3" allows TLS 1.0/1.1, but every TLS server block overrides it, so it applies to nothing today. Tidy it so a future server block cannot inherit it.
- This tool sees only what you point it at. Connections between your own services, a CDN and its origin, and third-party APIs need their own checks (see docs/ORIGIN_PROBE.md).
- Code findings are pattern matches: review each line to see whether the key protects long-lived data, short-lived tokens or nothing sensitive.

## References

- [FIPS 203, ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST IR 8547, Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final)
- [RFC 10024, hybrid ML-KEM key agreement for TLS 1.3](https://www.rfc-editor.org/info/rfc10024/)
- [FIPS 204, ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)

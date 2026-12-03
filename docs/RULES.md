# Rules

Every finding comes from one of these rules. The data lives in [src/rules.js](../src/rules.js) and [src/rules-extra.js](../src/rules-extra.js); this page is generated from it with `node scripts/rules-doc.js`.

- **Severity** is the starting level. Findings that expose recorded data can be raised one level by Mosca's rule.
- **Recorded data exposed** means traffic or data copied today could be read after a break (harvest now, decrypt later).
- Suppress a rule in `.pqcignore` by its id, for example `CERT_RSA legacy.example.com:443 until=2027-06-30 # reason`.

| Area | Rules |
|---|---|
| TLS endpoints | [TLS_NO_HYBRID_KEX](#tls_no_hybrid_kex), [TLS_RSA_KEY_TRANSPORT](#tls_rsa_key_transport), [TLS_LEGACY_VERSION](#tls_legacy_version), [TLS_HYBRID_OK](#tls_hybrid_ok), [CERT_RSA](#cert_rsa), [CERT_RSA_WEAK](#cert_rsa_weak), [CERT_ECDSA](#cert_ecdsa) |
| SSH | [SSH_NO_PQ_KEX](#ssh_no_pq_kex), [SSH_PQ_KEX_OK](#ssh_pq_kex_ok), [SSH_WEAK_KEX](#ssh_weak_kex), [SSH_HOSTKEY_RSA](#ssh_hostkey_rsa), [SSH_HOSTKEY_SHA1](#ssh_hostkey_sha1), [SSH_HOSTKEY_EC](#ssh_hostkey_ec) |
| Token signing (JWKS) | [JWKS_RSA](#jwks_rsa), [JWKS_RSA_WEAK](#jwks_rsa_weak), [JWKS_EC](#jwks_ec), [JWKS_PQ](#jwks_pq) |
| DNSSEC | [DNSSEC_RSA](#dnssec_rsa), [DNSSEC_RSA_SHA1](#dnssec_rsa_sha1), [DNSSEC_LEGACY_ALG](#dnssec_legacy_alg), [DNSSEC_RSA_SHORT](#dnssec_rsa_short), [DNSSEC_EC](#dnssec_ec) |
| Source code | [CODE_RSA_ENCRYPTION](#code_rsa_encryption), [CODE_RSA_KEYGEN](#code_rsa_keygen), [CODE_RSA_SIGNATURE](#code_rsa_signature), [CODE_EC_SIGNATURE](#code_ec_signature), [CODE_ECDH](#code_ecdh), [CODE_SIGNED_URL](#code_signed_url), [CODE_WEAK_HASH](#code_weak_hash), [CODE_WEAK_CIPHER](#code_weak_cipher), [CODE_TLS_LEGACY](#code_tls_legacy), [CODE_PRIVATE_KEY](#code_private_key), [CODE_PQC_PRESENT](#code_pqc_present) |
| Dependencies and containers | [DEP_CLASSICAL_CRYPTO_LIB](#dep_classical_crypto_lib), [DEP_PQC_LIB](#dep_pqc_lib), [DOCKER_BASE_NO_MLKEM](#docker_base_no_mlkem) |
| nginx | [NGINX_OPENSSL_NO_MLKEM](#nginx_openssl_no_mlkem), [NGINX_LEGACY_PROTOCOLS](#nginx_legacy_protocols), [NGINX_CURVE_PINNED](#nginx_curve_pinned), [NGINX_RSA_KX_CIPHERS](#nginx_rsa_kx_ciphers) |
| Apache, HAProxy, Envoy | [WEB_LEGACY_PROTOCOLS](#web_legacy_protocols), [WEB_RSA_KX_CIPHERS](#web_rsa_kx_ciphers), [WEB_GROUPS_PINNED](#web_groups_pinned), [WEB_TLS_LIB_NO_MLKEM](#web_tls_lib_no_mlkem) |
| VPN | [VPN_NO_PQ_KEX](#vpn_no_pq_kex), [VPN_PQ_OK](#vpn_pq_ok), [VPN_WEAK_CRYPTO](#vpn_weak_crypto) |
| AWS | [AWS_CF_OLD_TLS_POLICY](#aws_cf_old_tls_policy), [AWS_CF_ORIGIN_CLASSICAL](#aws_cf_origin_classical), [AWS_ACM_RSA](#aws_acm_rsa), [AWS_CF_SIGNING_KEY_RSA](#aws_cf_signing_key_rsa), [AWS_KMS_RSA_ENCRYPT](#aws_kms_rsa_encrypt), [AWS_KMS_CLASSICAL_SIGN](#aws_kms_classical_sign), [AWS_RDS_UNENCRYPTED](#aws_rds_unencrypted), [AWS_RDS_TLS_NOT_FORCED](#aws_rds_tls_not_forced), [AWS_RDS_RSA_CA](#aws_rds_rsa_ca), [AWS_ELB_POLICY_NO_PQ](#aws_elb_policy_no_pq) |
| Kubernetes | [K8S_CERT_RSA](#k8s_cert_rsa), [K8S_INGRESS_TLS](#k8s_ingress_tls) |
| Azure | [AZURE_TLS_OLD](#azure_tls_old), [AZURE_KEY_RSA](#azure_key_rsa) |
| GCP | [GCP_TLS_OLD](#gcp_tls_old), [GCP_KEY_RSA](#gcp_key_rsa) |
| Databases | [SQL_TLS_NOT_REQUIRED](#sql_tls_not_required) |

## TLS endpoints

### TLS_NO_HYBRID_KEX

**Endpoint does not accept hybrid post-quantum key exchange**

Severity **medium**, effort medium, category key-exchange. Broken by: quantum computer. Recorded data exposed: yes.

Traffic recorded today can be decrypted once a large quantum computer exists.

- **Next**: Enable the X25519MLKEM768 hybrid group. With OpenSSL 3.5 or later it is the default; nginx and Apache pick it up with no config change.
- **Next**: On a CDN or load balancer, switch to a TLS policy with post-quantum support.
- **Planned**: Retest with: pqc-check hosts <host>

References: [RFC 10024, hybrid ML-KEM key agreement for TLS 1.3](https://www.rfc-editor.org/info/rfc10024/); [NIST IR 8547, Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final)

### TLS_RSA_KEY_TRANSPORT

**Endpoint accepts RSA key transport (TLS 1.2 cipher suites without ECDHE)**

Severity **high**, effort low, category key-exchange. Broken by: quantum computer, factoring break. Recorded data exposed: yes.

Whoever factors the server key can decrypt every recorded session that used these suites. No forward secrecy.

- **Now**: Remove non-ECDHE TLS 1.2 suites (AES128-GCM-SHA256, AES256-GCM-SHA384, AES*-SHA*). Keep ECDHE and TLS 1.3 only.
- **Now**: Retest with: pqc-check hosts <host>

References: [NIST IR 8547, Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final)

### TLS_LEGACY_VERSION

**Endpoint accepts TLS 1.0 or 1.1**

Severity **high**, effort low, category protocol. Broken by: already weak today. Recorded data exposed: no.

Deprecated protocol versions with known weaknesses.

- **Now**: Allow only TLS 1.2 and TLS 1.3.

References: [RFC 8996, deprecating TLS 1.0 and 1.1](https://www.rfc-editor.org/rfc/rfc8996)

### TLS_HYBRID_OK

**Endpoint accepts hybrid post-quantum key exchange (X25519MLKEM768)**

Severity **info**, effort none, category key-exchange. Broken by: nothing known. Recorded data exposed: no.

Recorded traffic stays protected even against a quantum computer, as long as one of X25519 or ML-KEM holds.

References: [RFC 10024, hybrid ML-KEM key agreement for TLS 1.3](https://www.rfc-editor.org/info/rfc10024/)

### CERT_RSA

**Server certificate uses an RSA key**

Severity **medium**, effort low, category signature. Broken by: quantum computer, factoring break. Recorded data exposed: no.

After a break, an attacker with a network position could impersonate the server. Past traffic is not exposed.

- **Next**: Reissue the certificate with an ECDSA P-256 key. This removes the factoring risk now.
- **Planned**: Move to ML-DSA certificates when your CA and browsers support them.

References: [FIPS 204, ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)

### CERT_RSA_WEAK

**Server certificate uses an RSA key shorter than 2048 bits**

Severity **high**, effort low, category signature. Broken by: already weak today, quantum computer, factoring break. Recorded data exposed: no.

Short RSA keys are within reach of classical factoring today.

- **Now**: Reissue with ECDSA P-256 (or RSA 3072 if ECDSA is not possible).

References: [NIST IR 8547, Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final)

### CERT_ECDSA

**Server certificate uses an elliptic-curve key**

Severity **low**, effort none, category signature. Broken by: quantum computer, discrete-log break. Recorded data exposed: no.

Safe against a factoring break. A quantum computer or discrete-log break would allow impersonation.

- **Planned**: Move to ML-DSA certificates when your CA and browsers support them.

References: [FIPS 204, ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)

## SSH

### SSH_NO_PQ_KEX

**SSH server does not offer post-quantum key exchange**

Severity **medium**, effort medium, category key-exchange. Broken by: quantum computer. Recorded data exposed: yes.

SSH sessions recorded today can be decrypted once a large quantum computer exists, including commands, files and any secrets typed.

- **Next**: Upgrade OpenSSH to 9.0 or later (sntrup761x25519-sha512) or 9.9 or later (mlkem768x25519-sha256); both are on by default.
- **Next**: If KexAlgorithms is set in sshd_config, add mlkem768x25519-sha256 and sntrup761x25519-sha512@openssh.com at the front.

References: [OpenSSH post-quantum cryptography](https://www.openssh.com/pq.html)

### SSH_PQ_KEX_OK

**SSH server offers post-quantum key exchange**

Severity **info**, effort none, category key-exchange. Broken by: nothing known. Recorded data exposed: no.

Clients that support it get a hybrid post-quantum key exchange.

References: [OpenSSH post-quantum cryptography](https://www.openssh.com/pq.html)

### SSH_WEAK_KEX

**SSH server offers weak classical key exchange (SHA-1 or 1024-bit groups)**

Severity **medium**, effort low, category key-exchange. Broken by: already weak today. Recorded data exposed: yes.

Legacy key-exchange methods are weak today, no breakthrough needed.

- **Now**: Remove diffie-hellman-group1-sha1, diffie-hellman-group14-sha1 and diffie-hellman-group-exchange-sha1 from KexAlgorithms.

References: [OpenSSH post-quantum cryptography](https://www.openssh.com/pq.html)

### SSH_HOSTKEY_RSA

**SSH server identifies itself with an RSA host key**

Severity **low**, effort low, category signature. Broken by: quantum computer, factoring break. Recorded data exposed: no.

After a break, an attacker with a network position could impersonate the server. Recorded sessions are not exposed by this.

- **Next**: Add an Ed25519 host key, publish its fingerprint, and remove the RSA key once clients trust the new one.

References: [OpenSSH post-quantum cryptography](https://www.openssh.com/pq.html)

### SSH_HOSTKEY_SHA1

**SSH server accepts legacy host key signatures (ssh-rsa with SHA-1, or ssh-dss)**

Severity **medium**, effort low, category signature. Broken by: already weak today, quantum computer, factoring break. Recorded data exposed: no.

SHA-1 signatures and 1024-bit DSA are weak today; OpenSSH disabled ssh-rsa by default in 8.8 and DSA in 9.8.

- **Now**: Remove ssh-rsa and ssh-dss from HostKeyAlgorithms; keep rsa-sha2-256/512 or move to Ed25519.

### SSH_HOSTKEY_EC

**SSH server identifies itself with an elliptic-curve host key**

Severity **low**, effort medium, category signature. Broken by: quantum computer, discrete-log break. Recorded data exposed: no.

Ed25519 and ECDSA host keys are strong today. A quantum computer could forge them, letting an attacker impersonate the server.

- **Planned**: Track post-quantum (ML-DSA) host key support in your SSH server and clients; some servers already offer it. Plan a host key rollover when both sides support it.

References: [OpenSSH post-quantum cryptography](https://www.openssh.com/pq.html)

## Token signing (JWKS)

### JWKS_RSA

**Token-signing keys (JWKS) are RSA**

Severity **medium**, effort medium, category signature. Broken by: quantum computer, factoring break. Recorded data exposed: no.

The public key is published, so after a factoring or quantum break anyone could derive the private key and mint valid login tokens.

- **Next**: Add an ES256 or EdDSA signing key to the key set, switch signing to it, keep the RSA key for verifying until old tokens expire, then remove it.
- **Planned**: Move to ML-DSA (JOSE "AKP" keys) when your identity provider and libraries support it.

References: [RFC 7517, JSON Web Key (JWK)](https://www.rfc-editor.org/rfc/rfc7517); [FIPS 204, ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)

### JWKS_RSA_WEAK

**Token-signing keys (JWKS) include RSA shorter than 2048 bits**

Severity **high**, effort low, category signature. Broken by: already weak today, quantum computer, factoring break. Recorded data exposed: no.

Short RSA keys are within reach of classical factoring today.

- **Now**: Rotate to ES256 or RSA 3072 and remove the short key from the key set.

References: [RFC 7517, JSON Web Key (JWK)](https://www.rfc-editor.org/rfc/rfc7517)

### JWKS_EC

**Token-signing keys (JWKS) are elliptic-curve or EdDSA**

Severity **low**, effort medium, category signature. Broken by: quantum computer, discrete-log break. Recorded data exposed: no.

Safe against a factoring break; a quantum computer or discrete-log break would allow forged tokens.

- **Planned**: Move to ML-DSA (JOSE "AKP" keys) when your identity provider and libraries support it.

References: [RFC 7517, JSON Web Key (JWK)](https://www.rfc-editor.org/rfc/rfc7517); [FIPS 204, ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)

### JWKS_PQ

**Token-signing keys (JWKS) include post-quantum keys**

Severity **info**, effort none, category signature. Broken by: nothing known. Recorded data exposed: no.

Post-quantum signing keys are already published.

References: [FIPS 204, ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)

## DNSSEC

### DNSSEC_RSA

**DNSSEC zone is signed with RSA**

Severity **low**, effort medium, category signature. Broken by: quantum computer, factoring break. Recorded data exposed: no.

After a break, signed DNS answers for this zone could be forged, letting an attacker redirect traffic.

- **Next**: Roll the zone to algorithm 13 (ECDSAP256SHA256) or 15 (ED25519) with your DNS provider.

References: [RFC 8624, DNSSEC algorithm requirements](https://www.rfc-editor.org/rfc/rfc8624)

### DNSSEC_RSA_SHA1

**DNSSEC zone uses RSA with SHA-1 (algorithm 5 or 7)**

Severity **high**, effort medium, category signature. Broken by: already weak today, quantum computer, factoring break. Recorded data exposed: no.

SHA-1 DNSSEC algorithms are deprecated and increasingly rejected by validating resolvers.

- **Now**: Roll the zone to algorithm 13 (ECDSAP256SHA256) or 15 (ED25519).

References: [RFC 8624, DNSSEC algorithm requirements](https://www.rfc-editor.org/rfc/rfc8624)

### DNSSEC_LEGACY_ALG

**DNSSEC zone uses a retired algorithm (DSA or GOST)**

Severity **high**, effort medium, category signature. Broken by: already weak today, quantum computer, discrete-log break. Recorded data exposed: no.

Algorithms 3, 6 and 12 must not be used for signing (RFC 8624); many validators treat such zones as unsigned.

- **Now**: Roll the zone to algorithm 13 (ECDSAP256SHA256) or 15 (ED25519).

References: [RFC 8624, DNSSEC algorithm requirements](https://www.rfc-editor.org/rfc/rfc8624)

### DNSSEC_RSA_SHORT

**DNSSEC zone uses RSA keys shorter than 2048 bits**

Severity **medium**, effort medium, category signature. Broken by: already weak today, quantum computer, factoring break. Recorded data exposed: no.

1024-bit RSA is below current guidance and within reach of well-resourced classical attackers.

- **Next**: Roll the zone to algorithm 13 (ECDSAP256SHA256) or 15 (ED25519), or at least to 2048-bit RSA keys.

References: [RFC 8624, DNSSEC algorithm requirements](https://www.rfc-editor.org/rfc/rfc8624)

### DNSSEC_EC

**DNSSEC zone is signed with an elliptic-curve algorithm**

Severity **info**, effort none, category signature. Broken by: quantum computer, discrete-log break. Recorded data exposed: no.

Safe against a factoring break. No post-quantum DNSSEC algorithm is standardised yet.

References: [RFC 8624, DNSSEC algorithm requirements](https://www.rfc-editor.org/rfc/rfc8624)

## Source code

### CODE_RSA_ENCRYPTION

**Code encrypts or wraps keys with RSA**

Severity **high**, effort medium, category encryption. Broken by: quantum computer, factoring break. Recorded data exposed: yes.

Data or keys encrypted this way can be decrypted later, including copies taken today.

- **Next**: Use ML-KEM (or a hybrid KEM) for key establishment, and symmetric AES-256 for the data itself.

References: [FIPS 203, ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)

### CODE_RSA_KEYGEN

**Code generates RSA keys**

Severity **medium**, effort medium, category agility. Broken by: quantum computer, factoring break. Recorded data exposed: no.

New RSA keys extend your dependency on RSA.

- **Next**: Generate ECDSA or Ed25519 keys now, and plan ML-DSA or ML-KEM keys. Keep the algorithm in configuration, not code.

References: [NIST IR 8547, Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final)

### CODE_RSA_SIGNATURE

**Code signs or verifies with RSA (for example RS256, PS256, RSA-SHA256)**

Severity **medium**, effort medium, category signature. Broken by: quantum computer, factoring break. Recorded data exposed: no.

Tokens or documents can be forged after a factoring or quantum break. If you only verify a third party's RSA tokens, add a second check that does not rely on that signature alone.

- **Next**: Sign with ES256 or EdDSA now, ML-DSA later. Record the algorithm and key id with every signature.

References: [FIPS 204, ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)

### CODE_EC_SIGNATURE

**Code signs or verifies with ECDSA or EdDSA**

Severity **low**, effort medium, category signature. Broken by: quantum computer, discrete-log break. Recorded data exposed: no.

Safe against a factoring break; vulnerable to a quantum computer or discrete-log break.

- **Planned**: Plan ML-DSA, and keep the algorithm name in configuration so it can change.

References: [FIPS 204, ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)

### CODE_ECDH

**Code uses classical ECDH key agreement**

Severity **medium**, effort medium, category key-exchange. Broken by: quantum computer, discrete-log break. Recorded data exposed: yes.

Secrets agreed this way can be recovered later from recorded exchanges.

- **Next**: Use a hybrid X25519 + ML-KEM construction from a reviewed library. Do not combine secrets yourself.

References: [FIPS 203, ML-KEM](https://csrc.nist.gov/pubs/fips/203/final); [RFC 10024, hybrid ML-KEM key agreement for TLS 1.3](https://www.rfc-editor.org/info/rfc10024/)

### CODE_SIGNED_URL

**Code creates CDN signed URLs or cookies**

Severity **low**, effort medium, category signature. Broken by: quantum computer, factoring break. Recorded data exposed: no.

If the signing key is RSA, a factoring break lets anyone mint signed links. Check the key type.

- **Next**: Use an ECDSA P-256 signing key where the CDN supports it.

References: [CloudFront signers for signed URLs and cookies](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/private-content-trusted-signers.html)

### CODE_WEAK_HASH

**Code uses MD5 or SHA-1**

Severity **low**, effort low, category hash. Broken by: already weak today. Recorded data exposed: no.

Broken for collision resistance. Fine for non-security checksums and HMAC-SHA1 in TOTP; review each use.

- **Next**: Use SHA-256 or SHA-384 for anything security-related.

### CODE_WEAK_CIPHER

**Code uses DES, 3DES, RC4 or ECB mode**

Severity **high**, effort low, category encryption. Broken by: already weak today. Recorded data exposed: yes.

Weak or broken today, no breakthrough needed.

- **Now**: Use AES-256-GCM or ChaCha20-Poly1305.

### CODE_TLS_LEGACY

**Code allows TLS 1.0 or 1.1**

Severity **medium**, effort low, category protocol. Broken by: already weak today. Recorded data exposed: no.

Deprecated protocol versions allowed by application code.

- **Now**: Set the minimum TLS version to 1.2.

References: [RFC 8996, deprecating TLS 1.0 and 1.1](https://www.rfc-editor.org/rfc/rfc8996)

### CODE_PRIVATE_KEY

**Private key material committed in the code tree**

Severity **critical**, effort low, category secret. Broken by: already weak today. Recorded data exposed: yes.

Anyone with repository access has the key.

- **Now**: Rotate the key, move it to a secrets manager, and remove it from git history.

### CODE_PQC_PRESENT

**Code already references post-quantum algorithms**

Severity **info**, effort none, category agility. Broken by: nothing known. Recorded data exposed: no.

Some post-quantum support is already in place.

References: [FIPS 203, ML-KEM](https://csrc.nist.gov/pubs/fips/203/final); [FIPS 204, ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)

## Dependencies and containers

### DEP_CLASSICAL_CRYPTO_LIB

**Project depends on an RSA- or ECC-only crypto library**

Severity **low**, effort medium, category agility. Broken by: quantum computer, factoring break, discrete-log break. Recorded data exposed: no.

These libraries only offer classical public-key algorithms; check what you use them for.

- **Next**: Use a maintained library with post-quantum support for new work, and keep algorithm choice in configuration.

References: [NIST IR 8547, Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final)

### DEP_PQC_LIB

**Project depends on a post-quantum crypto library**

Severity **info**, effort none, category agility. Broken by: nothing known. Recorded data exposed: no.

Post-quantum algorithms are available to the code.

References: [FIPS 203, ML-KEM](https://csrc.nist.gov/pubs/fips/203/final); [FIPS 204, ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)

### DOCKER_BASE_NO_MLKEM

**Container base image ships an OpenSSL without ML-KEM**

Severity **low**, effort medium, category key-exchange. Broken by: quantum computer. Recorded data exposed: yes.

Services in this image that use the system OpenSSL (nginx, curl, Python ssl, many runtimes) cannot offer hybrid post-quantum key exchange.

- **Next**: Move to a base image with OpenSSL 3.5 or later (for example Ubuntu 26.04 or Debian 13).

References: [RFC 10024, hybrid ML-KEM key agreement for TLS 1.3](https://www.rfc-editor.org/info/rfc10024/)

## nginx

### NGINX_OPENSSL_NO_MLKEM

**nginx is built with OpenSSL older than 3.5, so it cannot offer ML-KEM**

Severity **medium**, effort high, category key-exchange. Broken by: quantum computer. Recorded data exposed: yes.

Connections to this server use classical key exchange only, whatever the client offers.

- **Next**: Run nginx linked to OpenSSL 3.5 or later (for example a distribution release that ships it).
- **Next**: If a CDN connects to this server, check what the CDN offers first: docs/ORIGIN_PROBE.md. Upgrading does not help if the CDN only offers classical groups.

References: [RFC 10024, hybrid ML-KEM key agreement for TLS 1.3](https://www.rfc-editor.org/info/rfc10024/)

### NGINX_LEGACY_PROTOCOLS

**nginx ssl_protocols allows TLS 1.0 or 1.1**

Severity **medium**, effort low, category protocol. Broken by: already weak today. Recorded data exposed: no.

Deprecated protocols allowed. If this line is global, a server block without its own ssl_protocols inherits it.

- **Now**: Set ssl_protocols TLSv1.2 TLSv1.3; then nginx -t and a zero-downtime reload.

References: [RFC 8996, deprecating TLS 1.0 and 1.1](https://www.rfc-editor.org/rfc/rfc8996)

### NGINX_CURVE_PINNED

**nginx ssl_ecdh_curve pins groups without X25519MLKEM768**

Severity **medium**, effort low, category key-exchange. Broken by: quantum computer. Recorded data exposed: yes.

Even with OpenSSL 3.5 the hybrid group stays disabled.

- **Next**: Remove ssl_ecdh_curve, or list X25519MLKEM768 first (for example X25519MLKEM768:X25519:prime256v1).

References: [RFC 10024, hybrid ML-KEM key agreement for TLS 1.3](https://www.rfc-editor.org/info/rfc10024/)

### NGINX_RSA_KX_CIPHERS

**nginx ssl_ciphers includes RSA key-transport suites**

Severity **high**, effort low, category key-exchange. Broken by: quantum computer, factoring break. Recorded data exposed: yes.

Clients that pick these suites have no forward secrecy.

- **Now**: Keep only ECDHE suites for TLS 1.2 (TLS 1.3 suites are always forward secret).

References: [NIST IR 8547, Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final)

## Apache, HAProxy, Envoy

### WEB_LEGACY_PROTOCOLS

**Web server or proxy allows TLS 1.0 or 1.1**

Severity **medium**, effort low, category protocol. Broken by: already weak today. Recorded data exposed: no.

Deprecated protocol versions are allowed.

- **Now**: Allow only TLS 1.2 and TLS 1.3.

References: [RFC 8996, deprecating TLS 1.0 and 1.1](https://www.rfc-editor.org/rfc/rfc8996)

### WEB_RSA_KX_CIPHERS

**Web server or proxy cipher list includes RSA key-transport suites**

Severity **high**, effort low, category key-exchange. Broken by: quantum computer, factoring break. Recorded data exposed: yes.

Clients that pick these suites have no forward secrecy.

- **Now**: Keep only ECDHE suites for TLS 1.2.

References: [NIST IR 8547, Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final)

### WEB_GROUPS_PINNED

**Web server or proxy pins key-exchange groups without X25519MLKEM768**

Severity **medium**, effort low, category key-exchange. Broken by: quantum computer. Recorded data exposed: yes.

Even with OpenSSL 3.5 or a PQ-capable TLS library, the hybrid group stays disabled.

- **Next**: Add X25519MLKEM768 first in the curve or group list, or remove the setting to use the library default.

References: [RFC 10024, hybrid ML-KEM key agreement for TLS 1.3](https://www.rfc-editor.org/info/rfc10024/)

### WEB_TLS_LIB_NO_MLKEM

**Server is built with OpenSSL older than 3.5, so it cannot offer ML-KEM**

Severity **medium**, effort high, category key-exchange. Broken by: quantum computer. Recorded data exposed: yes.

Connections to this server use classical key exchange only, whatever the client offers.

- **Next**: Run the server linked to OpenSSL 3.5 or later (for example a distribution release that ships it).

References: [RFC 10024, hybrid ML-KEM key agreement for TLS 1.3](https://www.rfc-editor.org/info/rfc10024/)

## VPN

### VPN_NO_PQ_KEX

**VPN key exchange is classical only**

Severity **medium**, effort medium, category key-exchange. Broken by: quantum computer. Recorded data exposed: yes.

VPN traffic recorded today can be decrypted once a large quantum computer exists.

- **Next**: IPsec (strongSwan 6.0+): add an ML-KEM additional key exchange, for example proposals = aes256-sha256-x25519-ke1_mlkem768.
- **Next**: WireGuard: add a PresharedKey per peer; it mixes a symmetric secret into the handshake.

References: [RFC 9370, multiple key exchanges in IKEv2](https://www.rfc-editor.org/rfc/rfc9370); [WireGuard protocol (pre-shared key)](https://www.wireguard.com/protocol/)

### VPN_PQ_OK

**VPN configuration includes post-quantum protection**

Severity **info**, effort none, category key-exchange. Broken by: nothing known. Recorded data exposed: no.

Recorded VPN traffic is protected against a future quantum computer.

References: [RFC 9370, multiple key exchanges in IKEv2](https://www.rfc-editor.org/rfc/rfc9370); [WireGuard protocol (pre-shared key)](https://www.wireguard.com/protocol/)

### VPN_WEAK_CRYPTO

**VPN configuration allows weak classical algorithms**

Severity **high**, effort low, category key-exchange. Broken by: already weak today. Recorded data exposed: yes.

Small Diffie-Hellman groups, SHA-1, 3DES or old TLS versions are weak today.

- **Now**: Remove modp768/1024/1536, sha1, 3des and TLS versions below 1.2 from the configuration.

## AWS

### AWS_CF_OLD_TLS_POLICY

**CloudFront viewer TLS policy allows versions below TLS 1.2**

Severity **high**, effort low, category protocol. Broken by: already weak today. Recorded data exposed: no.

Viewers can connect with deprecated TLS versions.

- **Now**: Set the minimum protocol version to TLSv1.2_2021 or newer.

References: [CloudFront TLS policy with post-quantum support](https://aws.amazon.com/about-aws/whats-new/2025/09/amazon-cloudfront-TLS-policy-post-quantum-support/)

### AWS_CF_ORIGIN_CLASSICAL

**CloudFront to origin connections: check the key exchange**

Severity **low**, effort high, category key-exchange. Broken by: quantum computer. Recorded data exposed: yes.

AWS documents post-quantum key exchange for viewer connections. The CloudFront to origin hop may still be classical; measure it.

- **Next**: Measure what CloudFront offers your origin: docs/ORIGIN_PROBE.md.
- **Planned**: If it is classical, CloudFront VPC origins keep that hop on the AWS private network.

References: [CloudFront TLS policy with post-quantum support](https://aws.amazon.com/about-aws/whats-new/2025/09/amazon-cloudfront-TLS-policy-post-quantum-support/)

### AWS_ACM_RSA

**ACM certificate in use has an RSA key**

Severity **medium**, effort low, category signature. Broken by: quantum computer, factoring break. Recorded data exposed: no.

After a factoring or quantum break, the certificate key could be derived and the site impersonated.

- **Next**: Request an ACM certificate with key algorithm EC_prime256v1 and attach it in place of the RSA one.

References: [FIPS 204, ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)

### AWS_CF_SIGNING_KEY_RSA

**CloudFront signed URL or cookie key is RSA**

Severity **medium**, effort medium, category signature. Broken by: quantum computer, factoring break. Recorded data exposed: no.

The public modulus can be recovered from a few signed URLs. After a factoring break, anyone could mint valid signed URLs and cookies for your private content.

- **Next**: Add an ECDSA P-256 public key to the key group and switch signing to it, then remove the RSA key.
- **Next**: Check that your signing library supports ECDSA before switching.

References: [CloudFront signers for signed URLs and cookies](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/private-content-trusted-signers.html)

### AWS_KMS_RSA_ENCRYPT

**Customer KMS key uses RSA for encryption**

Severity **high**, effort medium, category encryption. Broken by: quantum computer, factoring break. Recorded data exposed: yes.

Anything wrapped or encrypted with this key can be decrypted after a break, including copies taken today.

- **Next**: Use symmetric KMS keys (AES-256) for data encryption, or ML-KEM where you need asymmetric key establishment.
- **Next**: Rewrap data keys that were wrapped with this RSA key.

References: [FIPS 203, ML-KEM](https://csrc.nist.gov/pubs/fips/203/final); [AWS post-quantum cryptography](https://aws.amazon.com/security/post-quantum-cryptography/)

### AWS_KMS_CLASSICAL_SIGN

**Customer KMS key signs with RSA or ECC**

Severity **low**, effort medium, category signature. Broken by: quantum computer. Recorded data exposed: no.

Signatures can be forged after a break. Plan the move to ML-DSA.

- **Planned**: Create an ML-DSA KMS key for new signatures and keep the old key for verifying history.

References: [FIPS 204, ML-DSA](https://csrc.nist.gov/pubs/fips/204/final); [AWS post-quantum cryptography](https://aws.amazon.com/security/post-quantum-cryptography/)

### AWS_RDS_UNENCRYPTED

**RDS instance storage is not encrypted**

Severity **high**, effort high, category encryption. Broken by: already weak today. Recorded data exposed: yes.

Snapshots and storage are readable by anyone who gets access to them.

- **Now**: Encrypt via an encrypted snapshot copy and restore, in a maintenance window.

### AWS_RDS_TLS_NOT_FORCED

**RDS does not force TLS (rds.force_ssl is 0)**

Severity **high**, effort low, category protocol. Broken by: already weak today. Recorded data exposed: yes.

Clients may connect without encryption.

- **Now**: Set rds.force_ssl=1 in a custom parameter group and make clients verify the server certificate.

### AWS_RDS_RSA_CA

**RDS uses an RSA certificate authority**

Severity **low**, effort low, category signature. Broken by: quantum computer, factoring break. Recorded data exposed: no.

Server impersonation inside the network after a break. Needs a network position in your VPC.

- **Planned**: Switch the instance to the rds-ca-ecc384-g1 CA and update client trust stores.

### AWS_ELB_POLICY_NO_PQ

**Load balancer TLS listener policy is not a post-quantum policy**

Severity **medium**, effort low, category key-exchange. Broken by: quantum computer. Recorded data exposed: yes.

Clients cannot negotiate hybrid post-quantum key exchange with this listener.

- **Next**: Switch the listener to an AWS TLS policy whose name includes PQ. Check the current list in the ELB docs.

References: [AWS post-quantum cryptography](https://aws.amazon.com/security/post-quantum-cryptography/)

## Kubernetes

### K8S_CERT_RSA

**Kubernetes certificate (cert-manager) uses an RSA private key**

Severity **medium**, effort low, category signature. Broken by: quantum computer, factoring break. Recorded data exposed: no.

cert-manager defaults to RSA. After a break, the certificate key could be derived and the service impersonated.

- **Next**: Set spec.privateKey.algorithm: ECDSA (size 256) and spec.privateKey.rotationPolicy: Always on the Certificate.

### K8S_INGRESS_TLS

**Kubernetes ingress controller TLS settings weaken post-quantum readiness**

Severity **medium**, effort low, category key-exchange. Broken by: quantum computer. Recorded data exposed: yes.

The controller configuration allows legacy protocols or pins key-exchange groups without the hybrid.

- **Next**: In the ingress-nginx ConfigMap, set ssl-protocols "TLSv1.2 TLSv1.3" and leave ssl-ecdh-curve unset or list X25519MLKEM768 first.

References: [RFC 10024, hybrid ML-KEM key agreement for TLS 1.3](https://www.rfc-editor.org/info/rfc10024/)

## Azure

### AZURE_TLS_OLD

**Azure service allows TLS versions below 1.2**

Severity **high**, effort low, category protocol. Broken by: already weak today. Recorded data exposed: no.

Clients can connect with deprecated TLS versions.

- **Now**: Set the minimum TLS version to 1.2 on the resource.

References: [RFC 8996, deprecating TLS 1.0 and 1.1](https://www.rfc-editor.org/rfc/rfc8996)

### AZURE_KEY_RSA

**Azure Key Vault key or certificate uses RSA**

Severity **medium**, effort medium, category signature. Broken by: quantum computer, factoring break. Recorded data exposed: no.

Signatures or wrapped keys that rely on this key are exposed after a break.

- **Next**: Use EC keys for signing now, symmetric keys for wrapping, and plan post-quantum keys when Key Vault offers them.

References: [FIPS 204, ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)

## GCP

### GCP_TLS_OLD

**GCP load balancer SSL policy allows TLS versions below 1.2**

Severity **high**, effort low, category protocol. Broken by: already weak today. Recorded data exposed: no.

Clients can connect with deprecated TLS versions.

- **Now**: Set the SSL policy minimum TLS version to TLS 1.2 and attach it to every HTTPS and SSL proxy.

References: [RFC 8996, deprecating TLS 1.0 and 1.1](https://www.rfc-editor.org/rfc/rfc8996)

### GCP_KEY_RSA

**GCP Cloud KMS key or certificate uses RSA**

Severity **medium**, effort medium, category signature. Broken by: quantum computer, factoring break. Recorded data exposed: no.

Signatures or encryption that rely on this key are exposed after a break.

- **Next**: Use EC keys for signing now; Cloud KMS also offers ML-DSA and ML-KEM keys for new work.

References: [FIPS 204, ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)

## Databases

### SQL_TLS_NOT_REQUIRED

**Managed database does not require TLS**

Severity **high**, effort low, category protocol. Broken by: already weak today. Recorded data exposed: yes.

Clients may connect without encryption.

- **Now**: Require TLS on the database and make clients verify the server certificate.

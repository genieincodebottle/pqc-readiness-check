// Rules for the scanners added in 0.2.0. Same shape as RULES in rules.js; merged there.

export const EXTRA_RULES = {
    // ---------------------------------------------------------------- SSH
    SSH_NO_PQ_KEX: {
        title: 'SSH server does not offer post-quantum key exchange',
        category: 'key-exchange', breaks: ['quantum'], harvest: true, severity: 'medium', effort: 'medium',
        impact: 'SSH sessions recorded today can be decrypted once a large quantum computer exists, including commands, files and any secrets typed.',
        mitigation: [
            ['next', 'Upgrade OpenSSH to 9.0 or later (sntrup761x25519-sha512) or 9.9 or later (mlkem768x25519-sha256); both are on by default.'],
            ['next', 'If KexAlgorithms is set in sshd_config, add mlkem768x25519-sha256 and sntrup761x25519-sha512@openssh.com at the front.'],
        ],
        refs: ['OPENSSH-PQ'],
    },
    SSH_PQ_KEX_OK: {
        title: 'SSH server offers post-quantum key exchange',
        category: 'key-exchange', breaks: [], harvest: false, severity: 'info', effort: 'none',
        impact: 'Clients that support it get a hybrid post-quantum key exchange.',
        mitigation: [], refs: ['OPENSSH-PQ'],
    },
    SSH_WEAK_KEX: {
        title: 'SSH server offers weak classical key exchange (SHA-1 or 1024-bit groups)',
        category: 'key-exchange', breaks: ['classical'], harvest: true, severity: 'medium', effort: 'low',
        impact: 'Legacy key-exchange methods are weak today, no breakthrough needed.',
        mitigation: [['now', 'Remove diffie-hellman-group1-sha1, diffie-hellman-group14-sha1 and diffie-hellman-group-exchange-sha1 from KexAlgorithms.']],
        refs: ['OPENSSH-PQ'],
    },
    SSH_HOSTKEY_RSA: {
        title: 'SSH server identifies itself with an RSA host key',
        category: 'signature', breaks: ['quantum', 'factoring'], harvest: false, severity: 'low', effort: 'low',
        impact: 'After a break, an attacker with a network position could impersonate the server. Recorded sessions are not exposed by this.',
        mitigation: [['next', 'Add an Ed25519 host key, publish its fingerprint, and remove the RSA key once clients trust the new one.']],
        refs: ['OPENSSH-PQ'],
    },
    SSH_HOSTKEY_SHA1: {
        title: 'SSH server accepts legacy host key signatures (ssh-rsa with SHA-1, or ssh-dss)',
        category: 'signature', breaks: ['classical', 'quantum', 'factoring'], harvest: false, severity: 'medium', effort: 'low',
        impact: 'SHA-1 signatures and 1024-bit DSA are weak today; OpenSSH disabled ssh-rsa by default in 8.8 and DSA in 9.8.',
        mitigation: [['now', 'Remove ssh-rsa and ssh-dss from HostKeyAlgorithms; keep rsa-sha2-256/512 or move to Ed25519.']],
        refs: [],
    },

    // ---------------------------------------------------------------- JWKS / token signing
    SSH_HOSTKEY_EC: {
        title: 'SSH server identifies itself with an elliptic-curve host key',
        category: 'signature', breaks: ['quantum', 'dlog'], harvest: false, severity: 'low', effort: 'medium',
        impact: 'Ed25519 and ECDSA host keys are strong today. A quantum computer could forge them, letting an attacker impersonate the server.',
        mitigation: [['planned', 'Track post-quantum (ML-DSA) host key support in your SSH server and clients; some servers already offer it. Plan a host key rollover when both sides support it.']],
        refs: ['OPENSSH-PQ'],
    },
    JWKS_RSA: {
        title: 'Token-signing keys (JWKS) are RSA',
        category: 'signature', breaks: ['quantum', 'factoring'], harvest: false, severity: 'medium', effort: 'medium',
        impact: 'The public key is published, so after a factoring or quantum break anyone could derive the private key and mint valid login tokens.',
        mitigation: [
            ['next', 'Add an ES256 or EdDSA signing key to the key set, switch signing to it, keep the RSA key for verifying until old tokens expire, then remove it.'],
            ['planned', 'Move to ML-DSA (JOSE "AKP" keys) when your identity provider and libraries support it.'],
        ],
        refs: ['RFC7517', 'FIPS204'],
    },
    JWKS_RSA_WEAK: {
        title: 'Token-signing keys (JWKS) include RSA shorter than 2048 bits',
        category: 'signature', breaks: ['classical', 'quantum', 'factoring'], harvest: false, severity: 'high', effort: 'low',
        impact: 'Short RSA keys are within reach of classical factoring today.',
        mitigation: [['now', 'Rotate to ES256 or RSA 3072 and remove the short key from the key set.']],
        refs: ['RFC7517'],
    },
    JWKS_EC: {
        title: 'Token-signing keys (JWKS) are elliptic-curve or EdDSA',
        category: 'signature', breaks: ['quantum', 'dlog'], harvest: false, severity: 'low', effort: 'medium',
        impact: 'Safe against a factoring break; a quantum computer or discrete-log break would allow forged tokens.',
        mitigation: [['planned', 'Move to ML-DSA (JOSE "AKP" keys) when your identity provider and libraries support it.']],
        refs: ['RFC7517', 'FIPS204'],
    },
    JWKS_PQ: {
        title: 'Token-signing keys (JWKS) include post-quantum keys',
        category: 'signature', breaks: [], harvest: false, severity: 'info', effort: 'none',
        impact: 'Post-quantum signing keys are already published.',
        mitigation: [], refs: ['FIPS204'],
    },

    // ---------------------------------------------------------------- DNSSEC
    DNSSEC_RSA: {
        title: 'DNSSEC zone is signed with RSA',
        category: 'signature', breaks: ['quantum', 'factoring'], harvest: false, severity: 'low', effort: 'medium',
        impact: 'After a break, signed DNS answers for this zone could be forged, letting an attacker redirect traffic.',
        mitigation: [['next', 'Roll the zone to algorithm 13 (ECDSAP256SHA256) or 15 (ED25519) with your DNS provider.']],
        refs: ['RFC8624'],
    },
    DNSSEC_RSA_SHA1: {
        title: 'DNSSEC zone uses RSA with SHA-1 (algorithm 5 or 7)',
        category: 'signature', breaks: ['classical', 'quantum', 'factoring'], harvest: false, severity: 'high', effort: 'medium',
        impact: 'SHA-1 DNSSEC algorithms are deprecated and increasingly rejected by validating resolvers.',
        mitigation: [['now', 'Roll the zone to algorithm 13 (ECDSAP256SHA256) or 15 (ED25519).']],
        refs: ['RFC8624'],
    },
    DNSSEC_LEGACY_ALG: {
        title: 'DNSSEC zone uses a retired algorithm (DSA or GOST)',
        category: 'signature', breaks: ['classical', 'quantum', 'dlog'], harvest: false, severity: 'high', effort: 'medium',
        impact: 'Algorithms 3, 6 and 12 must not be used for signing (RFC 8624); many validators treat such zones as unsigned.',
        mitigation: [['now', 'Roll the zone to algorithm 13 (ECDSAP256SHA256) or 15 (ED25519).']],
        refs: ['RFC8624'],
    },
    DNSSEC_RSA_SHORT: {
        title: 'DNSSEC zone uses RSA keys shorter than 2048 bits',
        category: 'signature', breaks: ['classical', 'quantum', 'factoring'], harvest: false, severity: 'medium', effort: 'medium',
        impact: '1024-bit RSA is below current guidance and within reach of well-resourced classical attackers.',
        mitigation: [['next', 'Roll the zone to algorithm 13 (ECDSAP256SHA256) or 15 (ED25519), or at least to 2048-bit RSA keys.']],
        refs: ['RFC8624'],
    },
    DNSSEC_EC: {
        title: 'DNSSEC zone is signed with an elliptic-curve algorithm',
        category: 'signature', breaks: ['quantum', 'dlog'], harvest: false, severity: 'info', effort: 'none',
        impact: 'Safe against a factoring break. No post-quantum DNSSEC algorithm is standardised yet.',
        mitigation: [], refs: ['RFC8624'],
    },

    // ---------------------------------------------------------------- dependencies and images
    DEP_CLASSICAL_CRYPTO_LIB: {
        title: 'Project depends on an RSA- or ECC-only crypto library',
        category: 'agility', breaks: ['quantum', 'factoring', 'dlog'], harvest: false, severity: 'low', effort: 'medium',
        impact: 'These libraries only offer classical public-key algorithms; check what you use them for.',
        mitigation: [['next', 'Use a maintained library with post-quantum support for new work, and keep algorithm choice in configuration.']],
        refs: ['IR8547'],
    },
    DEP_PQC_LIB: {
        title: 'Project depends on a post-quantum crypto library',
        category: 'agility', breaks: [], harvest: false, severity: 'info', effort: 'none',
        impact: 'Post-quantum algorithms are available to the code.',
        mitigation: [], refs: ['FIPS203', 'FIPS204'],
    },
    DOCKER_BASE_NO_MLKEM: {
        title: 'Container base image ships an OpenSSL without ML-KEM',
        category: 'key-exchange', breaks: ['quantum'], harvest: true, severity: 'low', effort: 'medium',
        impact: 'Services in this image that use the system OpenSSL (nginx, curl, Python ssl, many runtimes) cannot offer hybrid post-quantum key exchange.',
        mitigation: [['next', 'Move to a base image with OpenSSL 3.5 or later (for example Ubuntu 26.04 or Debian 13).']],
        refs: ['RFC10024'],
    },

    // ---------------------------------------------------------------- Apache, HAProxy, Envoy
    WEB_LEGACY_PROTOCOLS: {
        title: 'Web server or proxy allows TLS 1.0 or 1.1',
        category: 'protocol', breaks: ['classical'], harvest: false, severity: 'medium', effort: 'low',
        impact: 'Deprecated protocol versions are allowed.',
        mitigation: [['now', 'Allow only TLS 1.2 and TLS 1.3.']],
        refs: ['RFC8996'],
    },
    WEB_RSA_KX_CIPHERS: {
        title: 'Web server or proxy cipher list includes RSA key-transport suites',
        category: 'key-exchange', breaks: ['quantum', 'factoring'], harvest: true, severity: 'high', effort: 'low',
        impact: 'Clients that pick these suites have no forward secrecy.',
        mitigation: [['now', 'Keep only ECDHE suites for TLS 1.2.']],
        refs: ['IR8547'],
    },
    WEB_GROUPS_PINNED: {
        title: 'Web server or proxy pins key-exchange groups without X25519MLKEM768',
        category: 'key-exchange', breaks: ['quantum'], harvest: true, severity: 'medium', effort: 'low',
        impact: 'Even with OpenSSL 3.5 or a PQ-capable TLS library, the hybrid group stays disabled.',
        mitigation: [['next', 'Add X25519MLKEM768 first in the curve or group list, or remove the setting to use the library default.']],
        refs: ['RFC10024'],
    },

    WEB_TLS_LIB_NO_MLKEM: {
        title: 'Server is built with OpenSSL older than 3.5, so it cannot offer ML-KEM',
        category: 'key-exchange', breaks: ['quantum'], harvest: true, severity: 'medium', effort: 'high',
        impact: 'Connections to this server use classical key exchange only, whatever the client offers.',
        mitigation: [['next', 'Run the server linked to OpenSSL 3.5 or later (for example a distribution release that ships it).']],
        refs: ['RFC10024'],
    },

    // ---------------------------------------------------------------- VPN
    VPN_NO_PQ_KEX: {
        title: 'VPN key exchange is classical only',
        category: 'key-exchange', breaks: ['quantum'], harvest: true, severity: 'medium', effort: 'medium',
        impact: 'VPN traffic recorded today can be decrypted once a large quantum computer exists.',
        mitigation: [
            ['next', 'IPsec (strongSwan 6.0+): add an ML-KEM additional key exchange, for example proposals = aes256-sha256-x25519-ke1_mlkem768.'],
            ['next', 'WireGuard: add a PresharedKey per peer; it mixes a symmetric secret into the handshake.'],
        ],
        refs: ['RFC9370', 'WIREGUARD'],
    },
    VPN_PQ_OK: {
        title: 'VPN configuration includes post-quantum protection',
        category: 'key-exchange', breaks: [], harvest: false, severity: 'info', effort: 'none',
        impact: 'Recorded VPN traffic is protected against a future quantum computer.',
        mitigation: [], refs: ['RFC9370', 'WIREGUARD'],
    },
    VPN_WEAK_CRYPTO: {
        title: 'VPN configuration allows weak classical algorithms',
        category: 'key-exchange', breaks: ['classical'], harvest: true, severity: 'high', effort: 'low',
        impact: 'Small Diffie-Hellman groups, SHA-1, 3DES or old TLS versions are weak today.',
        mitigation: [['now', 'Remove modp768/1024/1536, sha1, 3des and TLS versions below 1.2 from the configuration.']],
        refs: [],
    },

    // ---------------------------------------------------------------- Kubernetes, Azure, GCP (experimental)
    K8S_CERT_RSA: {
        title: 'Kubernetes certificate (cert-manager) uses an RSA private key',
        category: 'signature', breaks: ['quantum', 'factoring'], harvest: false, severity: 'medium', effort: 'low',
        impact: 'cert-manager defaults to RSA. After a break, the certificate key could be derived and the service impersonated.',
        mitigation: [['next', 'Set spec.privateKey.algorithm: ECDSA (size 256) and spec.privateKey.rotationPolicy: Always on the Certificate.']],
        refs: [],
    },
    K8S_INGRESS_TLS: {
        title: 'Kubernetes ingress controller TLS settings weaken post-quantum readiness',
        category: 'key-exchange', breaks: ['quantum'], harvest: true, severity: 'medium', effort: 'low',
        impact: 'The controller configuration allows legacy protocols or pins key-exchange groups without the hybrid.',
        mitigation: [['next', 'In the ingress-nginx ConfigMap, set ssl-protocols "TLSv1.2 TLSv1.3" and leave ssl-ecdh-curve unset or list X25519MLKEM768 first.']],
        refs: ['RFC10024'],
    },
    AZURE_TLS_OLD: {
        title: 'Azure service allows TLS versions below 1.2',
        category: 'protocol', breaks: ['classical'], harvest: false, severity: 'high', effort: 'low',
        impact: 'Clients can connect with deprecated TLS versions.',
        mitigation: [['now', 'Set the minimum TLS version to 1.2 on the resource.']],
        refs: ['RFC8996'],
    },
    AZURE_KEY_RSA: {
        title: 'Azure Key Vault key or certificate uses RSA',
        category: 'signature', breaks: ['quantum', 'factoring'], harvest: false, severity: 'medium', effort: 'medium',
        impact: 'Signatures or wrapped keys that rely on this key are exposed after a break.',
        mitigation: [['next', 'Use EC keys for signing now, symmetric keys for wrapping, and plan post-quantum keys when Key Vault offers them.']],
        refs: ['FIPS204'],
    },
    GCP_TLS_OLD: {
        title: 'GCP load balancer SSL policy allows TLS versions below 1.2',
        category: 'protocol', breaks: ['classical'], harvest: false, severity: 'high', effort: 'low',
        impact: 'Clients can connect with deprecated TLS versions.',
        mitigation: [['now', 'Set the SSL policy minimum TLS version to TLS 1.2 and attach it to every HTTPS and SSL proxy.']],
        refs: ['RFC8996'],
    },
    GCP_KEY_RSA: {
        title: 'GCP Cloud KMS key or certificate uses RSA',
        category: 'signature', breaks: ['quantum', 'factoring'], harvest: false, severity: 'medium', effort: 'medium',
        impact: 'Signatures or encryption that rely on this key are exposed after a break.',
        mitigation: [['next', 'Use EC keys for signing now; Cloud KMS also offers ML-DSA and ML-KEM keys for new work.']],
        refs: ['FIPS204'],
    },
    SQL_TLS_NOT_REQUIRED: {
        title: 'Managed database does not require TLS',
        category: 'protocol', breaks: ['classical'], harvest: true, severity: 'high', effort: 'low',
        impact: 'Clients may connect without encryption.',
        mitigation: [['now', 'Require TLS on the database and make clients verify the server certificate.']],
        refs: [],
    },
};

export const EXTRA_REFERENCES = {
    'OPENSSH-PQ': ['OpenSSH post-quantum cryptography', 'https://www.openssh.com/pq.html'],
    RFC7517: ['RFC 7517, JSON Web Key (JWK)', 'https://www.rfc-editor.org/rfc/rfc7517'],
    RFC8624: ['RFC 8624, DNSSEC algorithm requirements', 'https://www.rfc-editor.org/rfc/rfc8624'],
    RFC9370: ['RFC 9370, multiple key exchanges in IKEv2', 'https://www.rfc-editor.org/rfc/rfc9370'],
    WIREGUARD: ['WireGuard protocol (pre-shared key)', 'https://www.wireguard.com/protocol/'],
};

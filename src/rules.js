// Risk knowledge base. Every scanner emits findings that reference a rule id here.
//
// breaks: which scenarios defeat the finding's cryptography
//   quantum   a large error-corrected quantum computer running Shor's algorithm (breaks RSA and ECC)
//   factoring a practical classical factoring algorithm (breaks RSA only)
//   dlog      a practical classical discrete-logarithm algorithm (breaks ECC and finite-field DH)
//   classical already weak today, no new breakthrough needed
// harvest: true when traffic or data recorded TODAY could be decrypted later
//   (harvest now, decrypt later). Signatures and authentication are false: a forger
//   needs the break at the moment of forging.

import { EXTRA_RULES, EXTRA_REFERENCES } from './rules-extra.js';

export const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'];

export const RULES = {
    // ---------------------------------------------------------------- TLS endpoints
    TLS_NO_HYBRID_KEX: {
        title: 'Endpoint does not accept hybrid post-quantum key exchange',
        category: 'key-exchange', breaks: ['quantum'], harvest: true, severity: 'medium', effort: 'medium',
        impact: 'Traffic recorded today can be decrypted once a large quantum computer exists.',
        mitigation: [
            ['next', 'Enable the X25519MLKEM768 hybrid group. With OpenSSL 3.5 or later it is the default; nginx and Apache pick it up with no config change.'],
            ['next', 'On a CDN or load balancer, switch to a TLS policy with post-quantum support.'],
            ['planned', 'Retest with: pqc-check hosts <host>'],
        ],
        refs: ['RFC10024', 'IR8547'],
    },
    TLS_RSA_KEY_TRANSPORT: {
        title: 'Endpoint accepts RSA key transport (TLS 1.2 cipher suites without ECDHE)',
        category: 'key-exchange', breaks: ['quantum', 'factoring'], harvest: true, severity: 'high', effort: 'low',
        impact: 'Whoever factors the server key can decrypt every recorded session that used these suites. No forward secrecy.',
        mitigation: [
            ['now', 'Remove non-ECDHE TLS 1.2 suites (AES128-GCM-SHA256, AES256-GCM-SHA384, AES*-SHA*). Keep ECDHE and TLS 1.3 only.'],
            ['now', 'Retest with: pqc-check hosts <host>'],
        ],
        refs: ['IR8547'],
    },
    TLS_LEGACY_VERSION: {
        title: 'Endpoint accepts TLS 1.0 or 1.1',
        category: 'protocol', breaks: ['classical'], harvest: false, severity: 'high', effort: 'low',
        impact: 'Deprecated protocol versions with known weaknesses.',
        mitigation: [['now', 'Allow only TLS 1.2 and TLS 1.3.']],
        refs: ['RFC8996'],
    },
    TLS_HYBRID_OK: {
        title: 'Endpoint accepts hybrid post-quantum key exchange (X25519MLKEM768)',
        category: 'key-exchange', breaks: [], harvest: false, severity: 'info', effort: 'none',
        impact: 'Recorded traffic stays protected even against a quantum computer, as long as one of X25519 or ML-KEM holds.',
        mitigation: [], refs: ['RFC10024'],
    },
    CERT_RSA: {
        title: 'Server certificate uses an RSA key',
        category: 'signature', breaks: ['quantum', 'factoring'], harvest: false, severity: 'medium', effort: 'low',
        impact: 'After a break, an attacker with a network position could impersonate the server. Past traffic is not exposed.',
        mitigation: [
            ['next', 'Reissue the certificate with an ECDSA P-256 key. This removes the factoring risk now.'],
            ['planned', 'Move to ML-DSA certificates when your CA and browsers support them.'],
        ],
        refs: ['FIPS204'],
    },
    CERT_RSA_WEAK: {
        title: 'Server certificate uses an RSA key shorter than 2048 bits',
        category: 'signature', breaks: ['classical', 'quantum', 'factoring'], harvest: false, severity: 'high', effort: 'low',
        impact: 'Short RSA keys are within reach of classical factoring today.',
        mitigation: [['now', 'Reissue with ECDSA P-256 (or RSA 3072 if ECDSA is not possible).']],
        refs: ['IR8547'],
    },
    CERT_ECDSA: {
        title: 'Server certificate uses an elliptic-curve key',
        category: 'signature', breaks: ['quantum', 'dlog'], harvest: false, severity: 'low', effort: 'none',
        impact: 'Safe against a factoring break. A quantum computer or discrete-log break would allow impersonation.',
        mitigation: [['planned', 'Move to ML-DSA certificates when your CA and browsers support them.']],
        refs: ['FIPS204'],
    },

    // ---------------------------------------------------------------- nginx
    NGINX_OPENSSL_NO_MLKEM: {
        title: 'nginx is built with OpenSSL older than 3.5, so it cannot offer ML-KEM',
        category: 'key-exchange', breaks: ['quantum'], harvest: true, severity: 'medium', effort: 'high',
        impact: 'Connections to this server use classical key exchange only, whatever the client offers.',
        mitigation: [
            ['next', 'Run nginx linked to OpenSSL 3.5 or later (for example a distribution release that ships it).'],
            ['next', 'If a CDN connects to this server, check what the CDN offers first: docs/ORIGIN_PROBE.md. Upgrading does not help if the CDN only offers classical groups.'],
        ],
        refs: ['RFC10024'],
    },
    NGINX_LEGACY_PROTOCOLS: {
        title: 'nginx ssl_protocols allows TLS 1.0 or 1.1',
        category: 'protocol', breaks: ['classical'], harvest: false, severity: 'medium', effort: 'low',
        impact: 'Deprecated protocols allowed. If this line is global, a server block without its own ssl_protocols inherits it.',
        mitigation: [['now', 'Set ssl_protocols TLSv1.2 TLSv1.3; then nginx -t and a zero-downtime reload.']],
        refs: ['RFC8996'],
    },
    NGINX_CURVE_PINNED: {
        title: 'nginx ssl_ecdh_curve pins groups without X25519MLKEM768',
        category: 'key-exchange', breaks: ['quantum'], harvest: true, severity: 'medium', effort: 'low',
        impact: 'Even with OpenSSL 3.5 the hybrid group stays disabled.',
        mitigation: [['next', 'Remove ssl_ecdh_curve, or list X25519MLKEM768 first (for example X25519MLKEM768:X25519:prime256v1).']],
        refs: ['RFC10024'],
    },
    NGINX_RSA_KX_CIPHERS: {
        title: 'nginx ssl_ciphers includes RSA key-transport suites',
        category: 'key-exchange', breaks: ['quantum', 'factoring'], harvest: true, severity: 'high', effort: 'low',
        impact: 'Clients that pick these suites have no forward secrecy.',
        mitigation: [['now', 'Keep only ECDHE suites for TLS 1.2 (TLS 1.3 suites are always forward secret).']],
        refs: ['IR8547'],
    },

    // ---------------------------------------------------------------- AWS
    AWS_CF_OLD_TLS_POLICY: {
        title: 'CloudFront viewer TLS policy allows versions below TLS 1.2',
        category: 'protocol', breaks: ['classical'], harvest: false, severity: 'high', effort: 'low',
        impact: 'Viewers can connect with deprecated TLS versions.',
        mitigation: [['now', 'Set the minimum protocol version to TLSv1.2_2021 or newer.']],
        refs: ['AWS-CF-PQ'],
    },
    AWS_CF_ORIGIN_CLASSICAL: {
        title: 'CloudFront to origin connections: check the key exchange',
        category: 'key-exchange', breaks: ['quantum'], harvest: true, severity: 'low', effort: 'high',
        impact: 'AWS documents post-quantum key exchange for viewer connections. The CloudFront to origin hop may still be classical; measure it.',
        mitigation: [
            ['next', 'Measure what CloudFront offers your origin: docs/ORIGIN_PROBE.md.'],
            ['planned', 'If it is classical, CloudFront VPC origins keep that hop on the AWS private network.'],
        ],
        refs: ['AWS-CF-PQ'],
    },
    AWS_ACM_RSA: {
        title: 'ACM certificate in use has an RSA key',
        category: 'signature', breaks: ['quantum', 'factoring'], harvest: false, severity: 'medium', effort: 'low',
        impact: 'After a factoring or quantum break, the certificate key could be derived and the site impersonated.',
        mitigation: [['next', 'Request an ACM certificate with key algorithm EC_prime256v1 and attach it in place of the RSA one.']],
        refs: ['FIPS204'],
    },
    AWS_CF_SIGNING_KEY_RSA: {
        title: 'CloudFront signed URL or cookie key is RSA',
        category: 'signature', breaks: ['quantum', 'factoring'], harvest: false, severity: 'medium', effort: 'medium',
        impact: 'The public modulus can be recovered from a few signed URLs. After a factoring break, anyone could mint valid signed URLs and cookies for your private content.',
        mitigation: [
            ['next', 'Add an ECDSA P-256 public key to the key group and switch signing to it, then remove the RSA key.'],
            ['next', 'Check that your signing library supports ECDSA before switching.'],
        ],
        refs: ['AWS-CF-SIGNERS'],
    },
    AWS_KMS_RSA_ENCRYPT: {
        title: 'Customer KMS key uses RSA for encryption',
        category: 'encryption', breaks: ['quantum', 'factoring'], harvest: true, severity: 'high', effort: 'medium',
        impact: 'Anything wrapped or encrypted with this key can be decrypted after a break, including copies taken today.',
        mitigation: [
            ['next', 'Use symmetric KMS keys (AES-256) for data encryption, or ML-KEM where you need asymmetric key establishment.'],
            ['next', 'Rewrap data keys that were wrapped with this RSA key.'],
        ],
        refs: ['FIPS203', 'AWS-PQC'],
    },
    AWS_KMS_CLASSICAL_SIGN: {
        title: 'Customer KMS key signs with RSA or ECC',
        category: 'signature', breaks: ['quantum'], harvest: false, severity: 'low', effort: 'medium',
        impact: 'Signatures can be forged after a break. Plan the move to ML-DSA.',
        mitigation: [['planned', 'Create an ML-DSA KMS key for new signatures and keep the old key for verifying history.']],
        refs: ['FIPS204', 'AWS-PQC'],
    },
    AWS_RDS_UNENCRYPTED: {
        title: 'RDS instance storage is not encrypted',
        category: 'encryption', breaks: ['classical'], harvest: true, severity: 'high', effort: 'high',
        impact: 'Snapshots and storage are readable by anyone who gets access to them.',
        mitigation: [['now', 'Encrypt via an encrypted snapshot copy and restore, in a maintenance window.']],
        refs: [],
    },
    AWS_RDS_TLS_NOT_FORCED: {
        title: 'RDS does not force TLS (rds.force_ssl is 0)',
        category: 'protocol', breaks: ['classical'], harvest: true, severity: 'high', effort: 'low',
        impact: 'Clients may connect without encryption.',
        mitigation: [['now', 'Set rds.force_ssl=1 in a custom parameter group and make clients verify the server certificate.']],
        refs: [],
    },
    AWS_RDS_RSA_CA: {
        title: 'RDS uses an RSA certificate authority',
        category: 'signature', breaks: ['quantum', 'factoring'], harvest: false, severity: 'low', effort: 'low',
        impact: 'Server impersonation inside the network after a break. Needs a network position in your VPC.',
        mitigation: [['planned', 'Switch the instance to the rds-ca-ecc384-g1 CA and update client trust stores.']],
        refs: [],
    },
    AWS_ELB_POLICY_NO_PQ: {
        title: 'Load balancer TLS listener policy is not a post-quantum policy',
        category: 'key-exchange', breaks: ['quantum'], harvest: true, severity: 'medium', effort: 'low',
        impact: 'Clients cannot negotiate hybrid post-quantum key exchange with this listener.',
        mitigation: [['next', 'Switch the listener to an AWS TLS policy whose name includes PQ. Check the current list in the ELB docs.']],
        refs: ['AWS-PQC'],
    },

    // ---------------------------------------------------------------- source code
    CODE_RSA_ENCRYPTION: {
        title: 'Code encrypts or wraps keys with RSA',
        category: 'encryption', breaks: ['quantum', 'factoring'], harvest: true, severity: 'high', effort: 'medium',
        impact: 'Data or keys encrypted this way can be decrypted later, including copies taken today.',
        mitigation: [['next', 'Use ML-KEM (or a hybrid KEM) for key establishment, and symmetric AES-256 for the data itself.']],
        refs: ['FIPS203'],
    },
    CODE_RSA_KEYGEN: {
        title: 'Code generates RSA keys',
        category: 'agility', breaks: ['quantum', 'factoring'], harvest: false, severity: 'medium', effort: 'medium',
        impact: 'New RSA keys extend your dependency on RSA.',
        mitigation: [['next', 'Generate ECDSA or Ed25519 keys now, and plan ML-DSA or ML-KEM keys. Keep the algorithm in configuration, not code.']],
        refs: ['IR8547'],
    },
    CODE_RSA_SIGNATURE: {
        title: 'Code signs or verifies with RSA (for example RS256, PS256, RSA-SHA256)',
        category: 'signature', breaks: ['quantum', 'factoring'], harvest: false, severity: 'medium', effort: 'medium',
        impact: 'Tokens or documents can be forged after a factoring or quantum break. If you only verify a third party\'s RSA tokens, add a second check that does not rely on that signature alone.',
        mitigation: [
            ['next', 'Sign with ES256 or EdDSA now, ML-DSA later. Record the algorithm and key id with every signature.'],
        ],
        refs: ['FIPS204'],
    },
    CODE_EC_SIGNATURE: {
        title: 'Code signs or verifies with ECDSA or EdDSA',
        category: 'signature', breaks: ['quantum', 'dlog'], harvest: false, severity: 'low', effort: 'medium',
        impact: 'Safe against a factoring break; vulnerable to a quantum computer or discrete-log break.',
        mitigation: [['planned', 'Plan ML-DSA, and keep the algorithm name in configuration so it can change.']],
        refs: ['FIPS204'],
    },
    CODE_ECDH: {
        title: 'Code uses classical ECDH key agreement',
        category: 'key-exchange', breaks: ['quantum', 'dlog'], harvest: true, severity: 'medium', effort: 'medium',
        impact: 'Secrets agreed this way can be recovered later from recorded exchanges.',
        mitigation: [['next', 'Use a hybrid X25519 + ML-KEM construction from a reviewed library. Do not combine secrets yourself.']],
        refs: ['FIPS203', 'RFC10024'],
    },
    CODE_SIGNED_URL: {
        title: 'Code creates CDN signed URLs or cookies',
        category: 'signature', breaks: ['quantum', 'factoring'], harvest: false, severity: 'low', effort: 'medium',
        impact: 'If the signing key is RSA, a factoring break lets anyone mint signed links. Check the key type.',
        mitigation: [['next', 'Use an ECDSA P-256 signing key where the CDN supports it.']],
        refs: ['AWS-CF-SIGNERS'],
    },
    CODE_WEAK_HASH: {
        title: 'Code uses MD5 or SHA-1',
        category: 'hash', breaks: ['classical'], harvest: false, severity: 'low', effort: 'low',
        impact: 'Broken for collision resistance. Fine for non-security checksums and HMAC-SHA1 in TOTP; review each use.',
        mitigation: [['next', 'Use SHA-256 or SHA-384 for anything security-related.']],
        refs: [],
    },
    CODE_WEAK_CIPHER: {
        title: 'Code uses DES, 3DES, RC4 or ECB mode',
        category: 'encryption', breaks: ['classical'], harvest: true, severity: 'high', effort: 'low',
        impact: 'Weak or broken today, no breakthrough needed.',
        mitigation: [['now', 'Use AES-256-GCM or ChaCha20-Poly1305.']],
        refs: [],
    },
    CODE_TLS_LEGACY: {
        title: 'Code allows TLS 1.0 or 1.1',
        category: 'protocol', breaks: ['classical'], harvest: false, severity: 'medium', effort: 'low',
        impact: 'Deprecated protocol versions allowed by application code.',
        mitigation: [['now', 'Set the minimum TLS version to 1.2.']],
        refs: ['RFC8996'],
    },
    CODE_PRIVATE_KEY: {
        title: 'Private key material committed in the code tree',
        category: 'secret', breaks: ['classical'], harvest: true, severity: 'critical', effort: 'low',
        impact: 'Anyone with repository access has the key.',
        mitigation: [
            ['now', 'Rotate the key, move it to a secrets manager, and remove it from git history.'],
        ],
        refs: [],
    },
    CODE_PQC_PRESENT: {
        title: 'Code already references post-quantum algorithms',
        category: 'agility', breaks: [], harvest: false, severity: 'info', effort: 'none',
        impact: 'Some post-quantum support is already in place.',
        mitigation: [], refs: ['FIPS203', 'FIPS204'],
    },
    ...EXTRA_RULES,
};

export const REFERENCES = {
    IR8547: ['NIST IR 8547, Transition to Post-Quantum Cryptography Standards', 'https://csrc.nist.gov/pubs/ir/8547/final'],
    FIPS203: ['FIPS 203, ML-KEM', 'https://csrc.nist.gov/pubs/fips/203/final'],
    FIPS204: ['FIPS 204, ML-DSA', 'https://csrc.nist.gov/pubs/fips/204/final'],
    RFC10024: ['RFC 10024, hybrid ML-KEM key agreement for TLS 1.3', 'https://www.rfc-editor.org/info/rfc10024/'],
    RFC8996: ['RFC 8996, deprecating TLS 1.0 and 1.1', 'https://www.rfc-editor.org/rfc/rfc8996'],
    'AWS-PQC': ['AWS post-quantum cryptography', 'https://aws.amazon.com/security/post-quantum-cryptography/'],
    'AWS-CF-PQ': ['CloudFront TLS policy with post-quantum support', 'https://aws.amazon.com/about-aws/whats-new/2025/09/amazon-cloudfront-TLS-policy-post-quantum-support/'],
    'AWS-CF-SIGNERS': ['CloudFront signers for signed URLs and cookies', 'https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/private-content-trusted-signers.html'],
    ...EXTRA_REFERENCES,
};

"""
Migration classifier data (stage 3): facts, contexts and rules. No logic lives here.

Each scanner finding gets one migration class, from the point of view of the scanned
project's own maintainers:

  change_code       the project can switch by itself today (the PQ algorithm, a library
                    that implements it, and a spec or peer that accepts it all exist)
  upgrade_library   the classical algorithm lives inside a dependency; the fix is a newer
                    or different dependency (rule says whether one exists yet: `ready`)
  blocked_protocol  a spec, a consensus rule, a hardware/cloud service or the peer fixes
                    the algorithm; the project cannot switch on its own
  already_hybrid    the classical half of a PQ/T hybrid; nothing to do
  needs_review      (round 5) the evidence for which protocol this is conflicts or points at a
                    standard the tables don't know; the classifier abstains instead of guessing
                    and reports its `best_guess`

Facts were checked on the web on 2026-12-07. Every rule cites the facts it relies on, so
when a fact changes (a library ships ML-DSA, an RFC is published) you edit FACTS and the
rules that cite it, and the classifier follows. Rules are tried in order; first match wins.
"""

from pqc_sentinel import protocol_specs as S

CHECKED_ON = "2026-12-07"

# --------------------------------------------------------------------------------------
# Facts (status of standards and libraries), each with sources.
# --------------------------------------------------------------------------------------
FACTS = {
    "pyca_pq": {
        "claim": "pyca/cryptography has ML-KEM and ML-DSA since 47.0.0 (2026-04-24, AWS-LC/BoringSSL "
                 "builds); 48.0.0 (2026-05-04) enables them with OpenSSL >= 3.5 and in the PyPI wheels. "
                 "49.0.0 (2026-06-12) adds X.509 signing/verification with ML-DSA. Latest 51.0.1 (2026-12-04).",
        "sources": ["https://cryptography.io/en/latest/changelog/",
                    "https://blog.trailofbits.com/2026/06/30/shipping-post-quantum-cryptography-to-python/"],
    },
    "pyca_mldsa_ed25519": {
        "claim": "pyca/cryptography 51.0.0 (2026-12-01) adds MLDSA44Ed25519PrivateKey/PublicKey for "
                 "OpenSSH ssh-mldsa44-ed25519 keys; FFDH deprecated in 50.0.0, DSA deprecated in 51.0.0.",
        "sources": ["https://cryptography.io/en/latest/changelog/"],
    },
    "pycryptodome_pq": {
        "claim": "PyCryptodome 4.7.0 (2026-11-30) ships Crypto.Signature.mldsa, Crypto.PublicKey.MLKEM "
                 "and HPKE with ML-KEM/hybrid KEMs (checked in the 4.7.0 wheel source).",
        "sources": ["https://pypi.org/project/pycryptodome/4.7.0/"],
    },
    "openssl35_hybrid_tls": {
        "claim": "OpenSSL 3.5 prefers X25519MLKEM768 by default in TLS 1.3 (default keyshares "
                 "X25519MLKEM768 + X25519). Python's ssl module inherits this; SSLContext.set_groups() "
                 "to pick groups explicitly arrives in Python 3.15.",
        "sources": ["https://postquantum.com/security-pqc/openssl-3-5-pqc-default/",
                    "https://docs.python.org/3.15/library/ssl.html"],
    },
    "ssh_hybrid_kex": {
        "claim": "mlkem768x25519-sha256 is RFC 10042 (Aug 2026, Informational). OpenSSH default since "
                 "10.0 (2025-04); OpenSSH 10.1+ warns on non-PQ kex. paramiko 5.1.0 (2026-10-17) adds and "
                 "prefers it; asyncssh 2.24.2 supports it (checked in source).",
        "sources": ["https://www.rfc-editor.org/rfc/rfc10042.html", "https://www.openssh.org/pq.html",
                    "https://www.openssh.org/releasenotes.html", "https://www.paramiko.org/changelog.html"],
    },
    "ssh_pq_sig": {
        "claim": "OpenSSH 10.4 (2026-07-06) added experimental ssh-mldsa44-ed25519 "
                 "(draft-miller-sshm-mldsa44-ed25519-composite-sigs); 10.6 (2026-10-06) enabled it, "
                 "10.6p2 allows it as a CA signature algorithm. Still an Internet-Draft; keys from the "
                 "experimental version had to be regenerated. paramiko 5.1.0 and asyncssh 2.24.2 do not "
                 "implement it (checked in source).",
        "sources": ["https://www.openssh.org/releasenotes.html",
                    "https://www.helpnetsecurity.com/2026/10/07/openssh-10-6-released/"],
    },
    "jose_mldsa": {
        "claim": "RFC 9964 (Proposed Standard, 2026-05-19) registers ML-DSA-44/65/87 for JOSE and COSE.",
        "sources": ["https://datatracker.ietf.org/doc/rfc9964/history/"],
    },
    "python_jose_libs": {
        "claim": "Python JOSE libraries: jwcrypto 1.6.3 implements ML-DSA (optional backend). PyJWT "
                 "2.15.1, Authlib 1.9.11, joserfc 1.8.0, josepy 2.3.0 and python-jose 3.5.0 do not "
                 "(checked in each wheel's source; joserfc tracks it in issue 131).",
        "sources": ["https://pypi.org/project/jwcrypto/", "https://github.com/authlib/joserfc/issues/131",
                    "https://opencbom.com/writing/ssh-jwt-post-quantum/"],
    },
    "webpki": {
        "claim": "No publicly trusted CA issues ML-DSA certificates. Let's Encrypt plans Merkle Tree "
                 "Certificates: staging late 2026, production 2027; no ACME account-key change announced.",
        "sources": ["https://www.helpnetsecurity.com/2026/06/05/lets-encrypt-mcts-web-post-quantum-authentication/",
                    "https://community.letsencrypt.org/t/post-quantum-crypto-roadmap/245173"],
    },
    "webauthn_cose": {
        "claim": "COSE has ML-DSA (RFC 9964); python-fido2 2.2.1 and webauthn (py_webauthn) 3.0.1 already "
                 "verify ML-DSA. The authenticator chooses the algorithm, so relying parties must keep "
                 "classical verification for existing authenticators. CTAP2 PIN/UV protocols fix P-256 ECDH.",
        "sources": ["https://datatracker.ietf.org/doc/rfc9964/history/", "https://pypi.org/project/fido2/",
                    "https://pypi.org/project/webauthn/"],
    },
    "webpush": {
        "claim": "Web Push encryption (RFC 8291) and VAPID (RFC 8292) fix P-256. "
                 "draft-thomson-webpush-hpke-00 (2026-07-24, Internet-Draft) would replace RFC 8291 with HPKE "
                 "and mandatory MLKEM768-X25519; browsers' push services must adopt it first.",
        "sources": ["https://datatracker.ietf.org/doc/draft-thomson-webpush-hpke/"],
    },
    "bitcoin": {
        "claim": "Bitcoin consensus fixes secp256k1 ECDSA/Schnorr. BIP-360 (P2MR) is a proposal, not "
                 "activated, and adds no PQ signature by itself. Ethereum and Nostr likewise fix secp256k1.",
        "sources": ["https://cointelegraph.com/features/bitcoin-s-quantum-upgrade-path-what-bip-360-changes-and-what-it-does-not"],
    },
    "cloud_kms": {
        "claim": "AWS KMS offers ML-DSA keys since 2025-06; Google Cloud KMS made ML-DSA/SLH-DSA/ML-KEM "
                 "GA on 2026-07-28; HashiCorp Vault transit has ml-dsa/hybrid key types in Enterprise only. "
                 "No Azure Key Vault ML-DSA key type found (not confirmed either way).",
        "sources": ["https://aws.amazon.com/about-aws/whats-new/2025/06/aws-kms-post-quantum-ml-dsa-digital-signatures",
                    "https://cloud.google.com/blog/products/identity-security/future-proofing-data-integrity-quantum-safe-digital-signatures-in-cloud-kms",
                    "https://developer.hashicorp.com/vault/api-docs/secret/transit"],
    },
    "tls_hybrid_draft": {
        "claim": "X25519MLKEM768 for TLS 1.3 is draft-ietf-tls-ecdhe-mlkem (-05, May 2026), not yet an RFC, "
                 "but deployed by default in OpenSSL 3.5, Chrome, Firefox and Cloudflare.",
        "sources": ["https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/"],
    },
    "x509_mldsa": {
        "claim": "RFC 9881 (Oct 2025) defines ML-DSA in X.509 certificates; cryptography>=49 can sign them.",
        "sources": ["https://www.rfc-editor.org/info/rfc9881"],
    },
    "cms_pq": {
        "claim": "RFC 9882 (Oct 2025) ML-DSA in CMS; RFC 9936 (Mar 2026) ML-KEM in CMS.",
        "sources": ["https://www.rfc-editor.org/rfc/rfc9882.html", "https://www.rfc-editor.org/rfc/rfc9936.html"],
    },
    "openpgp_pq": {
        "claim": "RFC 9980 (2026, Proposed Standard, from draft-ietf-openpgp-pqc) adds ML-KEM and ML-DSA "
                 "composites to OpenPGP.",
        "sources": ["https://datatracker.ietf.org/doc/rfc9980/", "https://postquantum.com/security-pqc/post-quantum-openpgp-rfc-9980/"],
    },
    "webrtc_pq": {
        "claim": "WebRTC DTLS: Firefox Nightly lists X25519MLKEM768 in WebRTC's supported groups and Chrome "
                 "is rolling out ML-KEM key exchange for WebRTC (w3c/webrtc-extensions#207, Aug 2025). No "
                 "browser accepts PQ certificates for DTLS fingerprints.",
        "sources": ["https://github.com/w3c/webrtc-extensions/issues/207"],
    },
    "jose_cose_pq_kem": {
        "claim": "No PQ KEM is registered for JOSE or COSE key agreement/key wrap: ML-KEM for JOSE/COSE "
                 "(draft-ietf-jose-pqc-kem) and COSE-HPKE PQ registrations (draft-ietf-cose-hpke-pq-pqt) "
                 "are Internet-Drafts (checked 2026-12-07).",
        "sources": ["https://datatracker.ietf.org/doc/draft-ietf-jose-pqc-kem/",
                    "https://datatracker.ietf.org/doc/draft-ietf-cose-hpke-pq-pqt/"],
    },
    "pqxdh": {
        "claim": "Signal's PQXDH spec (2023, ML-KEM-1024) replaces X3DH key agreement; identity keys stay XEdDSA.",
        "sources": ["https://signal.org/docs/specifications/pqxdh/"],
    },
    "unverified_peer": {
        "claim": "Assumed, not checked on the web: the named service/peer (Google token endpoints, "
                 "Microsoft Entra, HTTP Signatures peers, Sigstore, OpenPGP signers, HSMs) accepts no "
                 "PQ signature algorithm today.",
        "sources": [],
    },
}

# --------------------------------------------------------------------------------------
# Libraries
# --------------------------------------------------------------------------------------
# Scanner library names -> canonical names used below.
LIBRARY_ALIASES = {
    "jwt": "PyJWT", "openssl": "openssl CLI", "gpg": "gpg CLI", "ssh-keygen": "ssh-keygen CLI",
    "none (builtin pow)": "builtin pow", "boto3 (AWS KMS)": "boto3", "hvac (Vault transit)": "hvac",
}
# Round 10: operation pairs whose both halves in one file mean the code consumes what it produces.
LOOP_PAIRS = (("sign", "verify"), ("encrypt", "decrypt"))
# Round 12: what consumes what an operation produces (for "the other side is in this repo").
CONSUMER_OPS = {"sign": ("verify",), "keygen": ("verify", "encrypt")}

# Libraries whose calls are raw primitives: the project itself picked the algorithm.
PRIMITIVE_LIBS = {
    "pyca/cryptography", "PyCryptodome", "rsa", "ecdsa", "PyNaCl", "pyOpenSSL", "builtin pow",
    "fastecdsa", "starkbank-ecdsa", "ed25519", "M2Crypto", "coincurve", "secp256k1", "openssl CLI",
}

# --------------------------------------------------------------------------------------
# Contexts: what protocol a finding belongs to. A context is on for a finding if ANY of
# its signals fires. Signals:
#   library        finding's canonical library is in the list
#   file_import    the finding's file imports a module equal to / under one of these
#   project_import some file in the project does
#   path           regex on the finding's file path (searched)
#   file_text      regex on the finding's file source
#   project_text   regex on a file in the finding's directory or a parent directory (round 9;
#                  was any file of the project)
#   scope_text     regex on the innermost function/class around the finding plus the module
#                  docstring (module-level code: the whole file). Round 6.
# --------------------------------------------------------------------------------------
CONTEXTS = {
    "blockchain": {
        # Round 6: coincurve/secp256k1 alone are NOT evidence of a chain. They are curve libraries;
        # eciespy uses them for its own ECIES scheme. Chain-specific libraries, chain words in the
        # enclosing function (or module-level code), or a chain-named path are.
        "library": ["eth_keys", "py_ecc"],
        # file-level only: a project-wide import made every finding in a mixed project "blockchain"
        "file_import": ["eth_keys", "bitcoin", "bitcoinlib", "bip_utils", "bit", "web3", "eth_account",
                        "eth_utils", "nostr", "py_ecc", "solders", "solana", "monero", "pycoin"],
        "scope_text": S.BLOCKCHAIN_TEXT,
        "path": r"(?i)(^|/)(bitcoin|ethereum|eth|nostr|wallet|btc|crypto_?currency)(/|\.py$|_)",
    },
    # Round 6: helpers whose both ends belong to the project (a dummy timestamp server, a fake CA,
    # a mock peer). Nothing outside the project verifies what they produce.
    "test_helper": {
        "path": r"(?i)(^|/)(dummy|mock|fake|stub)[^/]*\.py$|(^|/)(testing|testutils?|test_?utils?|"
                r"test_?helpers?|conftest)(/|\.py$)",
        "scope_text": r"(?i)\bfor (testing|test) purposes\b|\btesting purposes only\b|\bonly (be )?used "
                      r"(for|in) (tests|testing)\b|\bnot (intended |meant )?for production\b|\bdummy "
                      r"(server|client|ca|tsa|authority|key|signer)\b",
    },
    "webauthn": {
        "file_import": ["fido2", "webauthn"],
        "path": r"(?i)(^|/)(webauthn|fido2?|ctap\w*|cose|attestation|u2f|passkeys?)(/|\.py$|_)",
    },
    "ssh_kex": {
        "path": r"(?i)(^|/)kex",
        "file_text": r"diffie-hellman-group|curve25519-sha256|ecdh-sha2-nistp|mlkem768x25519|sntrup761x25519",
    },
    "ssh": {
        "library": ["paramiko", "asyncssh", "ssh-keygen CLI"],
        "file_import": ["paramiko", "asyncssh", "fabric"],
        # "ecdsa-sha2-nistp256" alone is not enough: TUF/securesystemslib uses it as a scheme name.
        "file_text": r"\bssh-(rsa|ed25519|dss)\b|SSH_MSG|MSG_KEXINIT",
        "project_text": r"MSG_KEXINIT",   # the project implements SSH itself
    },
    "acme_webpki": {
        "library": ["acme"],
        "project_import": ["acme"],
        "file_text": r"(?i)letsencrypt|acme-v0\d|newAccount|new-reg",
    },
    "idp_fixed_alg": {   # a cloud identity provider decides which JWS algs it accepts
        "project_text": r"oauth2\.googleapis\.com|accounts\.google\.com|login\.microsoftonline\.com|"
                        r"login\.windows\.net",
    },
    "jose": {
        "library": ["PyJWT", "jwcrypto", "authlib", "joserfc", "josepy", "python-jose"],
        "file_import": ["jwt", "jose", "jwcrypto", "joserfc", "authlib.jose", "josepy"],
        "file_text": r"\b(RS|PS|ES)(256|384|512)\b|\bES256K\b|[\"']kty[\"']",
    },
    "http_signatures": {
        "file_text": r"(?i)http[-_ ]signature|\(request-target\)|draft-cavage",
    },
    "webpush": {
        "library": ["py_vapid", "http_ece"],
        "file_import": ["pywebpush", "py_vapid", "http_ece"],
        "file_text": r"(?i)\bvapid\b|aes128gcm|web ?push",
    },
    "pake_noise": {
        "library": ["spake2", "noiseprotocol"],
        "file_import": ["spake2", "noise"],
    },
    "openpgp": {
        "library": ["gpg CLI", "python-gnupg", "PGPy"],
        "file_import": ["gnupg", "pgpy"],
        "path": r"(?i)(^|/)_?(gpg|pgp|openpgp)(/|\.py$)",
    },
    "kms_with_pq": {
        "library": ["boto3", "google-cloud-kms"],
        "file_import": ["boto3", "botocore", "google.cloud.kms", "google.cloud.kms_v1"],
    },
    "kms_without_pq": {
        "library": ["azure-keyvault-keys", "hvac", "python-pkcs11", "PyKCS11"],
        "file_import": ["azure.keyvault", "hvac", "pkcs11", "PyKCS11"],
    },
    "sigstore": {
        "library": ["sigstore"],
        "file_import": ["sigstore"],
    },
    "file_has_pq": {   # this file already uses ML-DSA/ML-KEM/SLH-DSA (file-level on purpose)
        "file_text": r"(?i)\bml_?dsa|\bmldsa|\bml_?kem|\bmlkem|\bslh_?dsa",
    },
    # Round 7: the enclosing function does key agreement / key transport (key wrap, ECDH-ES, KEM),
    # even when the finding itself is the key load inside it.
    "kex_scope": {
        "scope_text": r"\.(exchange|encrypt|decrypt)\(|(?i:\b(key_?wrap|key_?unwrap|wrap_?key|unwrap_?key|"
                      r"ecdh(_es)?|key_?agreement|encapsulat\w*|decapsulat\w*)\b)",
    },
    "x509_issuer": {
        "file_text": r"CertificateBuilder\(|CertificateSigningRequestBuilder\(",
    },
}

# Project-wide flags computed by the classifier.
#   ssh_hybrid the project already implements a hybrid PQ SSH kex
PROJECT_FLAGS = {
    "ssh_hybrid": r"mlkem768x25519-sha256|sntrup761x25519-sha512",
    # Round 8: the project builds certificates or CSRs somewhere (so it may run its own PKI)
    "issues_certs": r"CertificateBuilder\(|CertificateSigningRequestBuilder\(",
}

KEX_ALGS = ["DH", "ECDH", "X25519", "X448"]
SIG_OPS = ["sign", "verify", "load", "keygen", "config"]

# --------------------------------------------------------------------------------------
# Rules, first match wins. `when` keys (all must hold):
#   hybrid, context (any of), context_all (all of), not_context (none of), library_in, library_kind
#   (primitive|protocol|unknown-lib, or a list), operation_in, algorithm_in, algorithm_not_in,
#   project_flag (all of), not_project_flag (none of), spec_status (list; None = no family attributed), spec_conflict, interop,
#   unknown_dominant
# `fix` may use {family}, {family_fix}, {conflict}, {interop} (filled in from the attribution).
# needs_review rules also report the class the rules would have given next (`best_guess`).
# `ready`: True if the remediation can be done with released software today.
# --------------------------------------------------------------------------------------
RULES = [
    {"id": "hybrid-half", "when": {"hybrid": True},
     "class": "already_hybrid", "ready": True, "confidence": "high", "facts": ["ssh_hybrid_kex"],
     "fix": "Classical half of a PQ/T hybrid key exchange. Nothing to do."},

    # ---- consensus and push protocols: nobody in the repo can change these
    {"id": "blockchain", "when": {"context": ["blockchain"]},
     "class": "blocked_protocol", "ready": False, "confidence": "high", "facts": ["bitcoin"],
     "fix": "The chain's consensus rules (or Nostr's NIPs) fix secp256k1. Track BIP-360 and successors; "
            "nothing to change in this code until a PQ signature type is activated."},
    {"id": "webpush", "when": {"context": ["webpush"]},
     "class": "blocked_protocol", "ready": False, "confidence": "high", "facts": ["webpush"],
     "fix": "RFC 8291/8292 fix P-256 ECDH/ECDSA. Watch draft-thomson-webpush-hpke (MLKEM768-X25519); switch "
            "once browsers' push services accept it."},
    # ---- both ends are the project's own (test/dummy helpers): no peer to wait for
    {"id": "test-helper", "when": {"context": ["test_helper"], "library_kind": "primitive"},
     "class": "change_code", "ready": True, "confidence": "medium", "facts": ["pyca_pq"],
     "fix": "Test or dummy helper: the project controls both ends, so it can use ML-DSA/ML-KEM "
            "(cryptography>=48) here as soon as the code it tests supports them."},
    {"id": "webauthn", "when": {"context": ["webauthn"]},
     "class": "blocked_protocol", "ready": False, "confidence": "high", "facts": ["webauthn_cose"],
     "fix": "The authenticator picks the algorithm. Make sure ML-DSA (COSE alg -48/-49/-50 per RFC 9964) is "
            "accepted and advertised; keep this classical path for existing authenticators."},

    # ---- protocol attribution from spec citations, paths and names (protocol_attribution.py).
    # Families with hand rules (ssh, jose, webauthn, ...) are "handled" and skip these.
    {"id": "spec-conflict", "when": {"spec_conflict": True},
     "class": "needs_review", "ready": False, "confidence": "low", "facts": [],
     "fix": "The code cites two protocol families with different answers ({family} and {conflict}). "
            "Review by hand which one this finding belongs to."},
    {"id": "spec-unknown", "when": {"unknown_dominant": True},
     "class": "needs_review", "ready": False, "confidence": "low", "facts": [],
     "fix": "This code mostly cites standards the classifier has no entry for ({interop}). Find the spec: if "
            "it defines a PQ algorithm, add it (change_code); if the peer or spec fixes the algorithm, it is "
            "blocked."},
    {"id": "spec-no-pq", "when": {"spec_status": ["no_pq"]},
     "class": "blocked_protocol", "ready": False, "confidence": "medium", "facts": [],
     "fix": "{family_fix}"},
    {"id": "spec-pq-spec-only", "when": {"spec_status": ["pq_spec_only"]},
     "class": "blocked_protocol", "ready": False, "confidence": "low", "facts": [],
     "fix": "{family_fix}"},
    {"id": "spec-pq-ready-own", "when": {"spec_status": ["pq_ready"], "library_kind": "primitive"},
     "class": "change_code", "ready": True, "confidence": "medium", "facts": ["pyca_pq"],
     "fix": "{family_fix}"},
    {"id": "spec-pq-ready-lib", "when": {"spec_status": ["pq_ready"]},
     "class": "upgrade_library", "ready": False, "confidence": "medium", "facts": [],
     "fix": "{family_fix} The protocol code lives in a dependency: upgrade it once it supports this."},
    # ---- SSH
    {"id": "ssh-kex-legacy", "when": {"context_all": ["ssh_kex", "ssh"], "library_kind": "primitive",
                                      "project_flag": ["ssh_hybrid"]},
     "class": "blocked_protocol", "ready": True, "confidence": "high", "facts": ["ssh_hybrid_kex"],
     "fix": "Hybrid mlkem768x25519-sha256 already exists here; this classical kex is kept for peers without "
            "it. Make sure the hybrid is preferred and plan to drop this once peers are on OpenSSH >= 9.9."},
    {"id": "ssh-kex-own", "when": {"context_all": ["ssh_kex", "ssh"], "library_kind": "primitive"},
     "class": "change_code", "ready": True, "confidence": "high", "facts": ["ssh_hybrid_kex", "pyca_pq"],
     "fix": "Implement mlkem768x25519-sha256 (RFC 10042) with cryptography>=48 "
            "(hazmat.primitives.asymmetric.mlkem.MLKEM768PrivateKey + X25519) and prefer it."},
    {"id": "ssh-kex-via-lib", "when": {"library_in": ["paramiko", "asyncssh"], "operation_in": ["key_exchange"]},
     "class": "upgrade_library", "ready": True, "confidence": "high", "facts": ["ssh_hybrid_kex"],
     "fix": "Upgrade to paramiko>=5.1.0 (or asyncssh>=2.24) with cryptography>=48; both negotiate "
            "mlkem768x25519-sha256 with OpenSSH >= 9.9 servers. Don't pin disabled_algorithms/kex lists that "
            "drop it."},
    # Round 9: key-exchange algorithms in SSH code outside a kex module (asyncssh's crypto/dh.py and
    # ec.py wrappers) are SSH kex, not SSH signatures.
    {"id": "ssh-kex-alg-legacy", "when": {"context": ["ssh"], "library_kind": "primitive",
                                          "algorithm_in": KEX_ALGS, "project_flag": ["ssh_hybrid"]},
     "class": "blocked_protocol", "ready": True, "confidence": "medium", "facts": ["ssh_hybrid_kex"],
     "fix": "Hybrid mlkem768x25519-sha256 already exists in this project; this classical key exchange is "
            "kept for peers without it. Make sure the hybrid is preferred and plan to drop this once peers "
            "are on OpenSSH >= 9.9."},
    {"id": "ssh-kex-alg-own", "when": {"context": ["ssh"], "library_kind": "primitive", "algorithm_in": KEX_ALGS},
     "class": "change_code", "ready": True, "confidence": "medium", "facts": ["ssh_hybrid_kex", "pyca_pq"],
     "fix": "Implement mlkem768x25519-sha256 (RFC 10042) with cryptography>=48 "
            "(hazmat.primitives.asymmetric.mlkem.MLKEM768PrivateKey + X25519) and prefer it."},
    {"id": "ssh-sig-own", "when": {"context": ["ssh"], "library_kind": "primitive", "operation_in": SIG_OPS,
                                   "algorithm_not_in": KEX_ALGS},
     "class": "change_code", "ready": True, "confidence": "medium", "facts": ["ssh_pq_sig", "pyca_mldsa_ed25519"],
     "fix": "Add the ssh-mldsa44-ed25519 key type (enabled in OpenSSH 10.6) using cryptography>=51 "
            "MLDSA44Ed25519PrivateKey. It is still an Internet-Draft and has already changed once, so ship "
            "it opt-in and keep classical key types for older peers."},
    {"id": "ssh-sig-via-lib", "when": {"context": ["ssh"], "library_kind": "protocol"},
     "class": "upgrade_library", "ready": False, "confidence": "medium", "facts": ["ssh_pq_sig"],
     "fix": "Needs paramiko/asyncssh to support ssh-mldsa44-ed25519 (OpenSSH 10.6 has it; neither Python "
            "library does yet). Then generate PQ user/host keys; servers must run OpenSSH >= 10.6."},

    # ---- WebPKI / ACME and identity providers fix the algorithm
    {"id": "acme-webpki", "when": {"context": ["acme_webpki"]},
     "class": "blocked_protocol", "ready": False, "confidence": "high", "facts": ["webpki"],
     "fix": "The CA decides: no public CA issues ML-DSA certs yet (Let's Encrypt: Merkle Tree Certificates, "
            "production planned 2027). Nothing to change until the CA and ACME accept PQ keys."},
    {"id": "idp-fixed-alg", "when": {"context": ["idp_fixed_alg"], "operation_in": SIG_OPS},
     "class": "blocked_protocol", "ready": False, "confidence": "medium", "facts": ["unverified_peer", "jose_mldsa"],
     "fix": "The identity provider (Google, Microsoft) decides which key and signature types it accepts "
            "for this credential (JWS algorithms such as RS256/ES256, or client certificates). Switch when "
            "it accepts ML-DSA (RFC 9964 for JWS, RFC 9881 for certificates)."},

    # ---- JOSE / JWT
    {"id": "jose-lib-has-pq", "when": {"library_in": ["jwcrypto"]},
     "class": "change_code", "ready": True, "confidence": "medium", "facts": ["python_jose_libs", "jose_mldsa"],
     "fix": "jwcrypto>=1.6.3 implements ML-DSA (RFC 9964). Allow ML-DSA-65 next to the classical algs; "
            "the token issuer/verifier on the other side must support it too."},
    {"id": "jose-lib-no-pq", "when": {"library_in": ["PyJWT", "authlib", "joserfc", "josepy", "python-jose"]},
     "class": "upgrade_library", "ready": False, "confidence": "high", "facts": ["python_jose_libs", "jose_mldsa"],
     "fix": "This JOSE library has no ML-DSA yet. Upgrade when it ships RFC 9964 algorithms, or move to "
            "jwcrypto>=1.6.3, which has them; then add ML-DSA to the allowed algorithms."},
    # JOSE/COSE key agreement and key wrap (ECDH-ES, RSA-OAEP, A*KW with ECDH): no registered PQ KEM.
    # Round 7: jose-own used to say change_code for these too (pycose in v7).
    {"id": "jose-own-kex", "when": {"context_all": ["jose", "kex_scope"], "library_kind": "primitive",
                                    "operation_in": ["key_exchange", "encrypt", "decrypt", "load"]},
     "class": "blocked_protocol", "ready": False, "confidence": "medium", "facts": ["jose_cose_pq_kem"],
     "fix": "JOSE/COSE key agreement or key wrap: ML-KEM for JOSE/COSE is still an Internet-Draft "
            "(draft-ietf-jose-pqc-kem, COSE-HPKE PQ). Keep this path; add the ML-KEM algorithms opt-in once "
            "the recipients you encrypt to support them."},
    {"id": "jose-own", "when": {"context": ["jose"], "library_kind": "primitive"},
     "class": "change_code", "ready": True, "confidence": "high", "facts": ["jose_mldsa", "pyca_pq"],
     "fix": "Implement ML-DSA-44/65/87 JWS (RFC 9964, kty AKP) with cryptography>=48 "
            "hazmat.primitives.asymmetric.mldsa. Keep the classical algorithms for existing issuers."},

    # ---- other protocols
    {"id": "http-signatures", "when": {"context": ["http_signatures"]},
     "class": "blocked_protocol", "ready": False, "confidence": "low", "facts": ["unverified_peer"],
     "fix": "The HTTP Signatures algorithm is agreed with the peer and no PQ algorithm is in use for this "
            "scheme. If the library is unmaintained, plan to replace it with an RFC 9421 implementation."},
    {"id": "pake-noise", "when": {"context": ["pake_noise"]},
     "class": "upgrade_library", "ready": False, "confidence": "high", "facts": [],
     "fix": "spake2/noiseprotocol have no PQ or hybrid variant. Needs a PQ/hybrid PAKE or Noise library "
            "first, then a protocol version bump on both ends."},
    {"id": "openpgp-tool", "when": {"library_in": ["gpg CLI", "python-gnupg", "PGPy"]},
     "class": "upgrade_library", "ready": False, "confidence": "low", "facts": ["openpgp_pq", "unverified_peer"],
     "fix": "The signature type is the signer's OpenPGP key. RFC 9980 (2026) adds ML-DSA/ML-KEM composites "
            "to OpenPGP; switch when the GnuPG/OpenPGP tool in use ships them and the signer has a PQ key."},
    # Round 13: the project makes OpenPGP keys or signatures itself on primitives (PGPy): it
    # implements the format, RFC 9980 defines PQ composites, and the key holders are its own users
    # (LABELING_GUIDE step 4 "not outside"), so this is code work. openpgp-own used to answer
    # blocked_protocol here and was wrong on all 31 PGPy calls in v12-fresh.
    {"id": "openpgp-impl", "when": {"context": ["openpgp"], "library_kind": "primitive",
                                    "openpgp_producer": True},
     "class": "change_code", "ready": True, "confidence": "medium", "facts": ["openpgp_pq", "pyca_pq"],
     "fix": "This project implements OpenPGP on primitives. Add the RFC 9980 composites, at least the "
            "mandatory ML-DSA-65+Ed25519 (algorithm 30) and ML-KEM-768+X25519 (35), built from "
            "cryptography>=48 ML-DSA/ML-KEM plus Ed25519/X25519. Keep the classical algorithms for "
            "existing keys."},
    # Only parses/verifies OpenPGP material that someone else's tool (GnuPG) produced.
    {"id": "openpgp-own", "when": {"context": ["openpgp"], "library_kind": "primitive"},
     "class": "blocked_protocol", "ready": False, "confidence": "medium", "facts": ["unverified_peer"],
     "fix": "Parses OpenPGP keys whose type the signer chose. Kept for existing GPG keys."},
    {"id": "kms-with-pq", "when": {"context": ["kms_with_pq"]},
     "class": "upgrade_library", "ready": True, "confidence": "medium", "facts": ["cloud_kms"],
     "fix": "The cloud KMS offers ML-DSA keys (AWS KMS, Google Cloud KMS). Create an ML-DSA key and handle "
            "its key spec in this signer."},
    {"id": "kms-without-pq", "when": {"context": ["kms_without_pq"]},
     "class": "blocked_protocol", "ready": False, "confidence": "medium", "facts": ["cloud_kms", "unverified_peer"],
     "fix": "The key lives in a service or device without a (generally available) ML-DSA key type. Switch "
            "when the service offers one (Vault: Enterprise only today)."},
    {"id": "sigstore", "when": {"context": ["sigstore"]},
     "class": "upgrade_library", "ready": False, "confidence": "low", "facts": ["unverified_peer"],
     "fix": "Sigstore (Fulcio/Rekor) signs with ECDSA. Needs PQ support in Sigstore and sigstore-python."},

    # Round 8: certificate/TLS signature verification in a project that never issues a certificate
    # or CSR. Whoever issued the certificates decides their key type; this code must keep accepting
    # them. "It depends on the PKI" only matters to an issuer.
    {"id": "cert-verify-only", "when": {"spec_status": ["depends"], "library_kind": "primitive",
                                        "operation_in": ["verify"], "not_project_flag": ["issues_certs"],
                                        "algorithm_not_in": KEX_ALGS},
     "class": "blocked_protocol", "ready": False, "confidence": "medium", "facts": ["x509_mldsa", "webpki"],
     "fix": "Verifies certificates or signatures that others issued; the issuers pick the key type. Keep "
            "accepting classical keys, and accept ML-DSA (RFC 9881, cryptography>=49) as issuers adopt it."},
    # Round 11/12: a project that owns its formats (Attributor.own_system: ships its own programs, no
    # wire-format schema, description doesn't veto) and builds certificates here runs its own CA for
    # its own components (Keylime's CA for agents and verifiers, Salt's tls/x509 modules).
    {"id": "own-system-ca", "when": {"own_system": True, "spec_status": ["depends"], "library_kind": "primitive",
                                     "context": ["x509_issuer"], "operation_in": ["sign", "keygen", "load"],
                                     "algorithm_not_in": KEX_ALGS},
     "class": "change_code", "ready": True, "confidence": "medium", "facts": ["pyca_pq", "x509_mldsa"],
     "fix": "This project ships {own} and no wire-format schema, and issues these certificates for its own components. Issue ML-DSA-65 "
            "certificates with cryptography>=49 once every component that verifies them runs a TLS/X.509 "
            "stack that accepts ML-DSA (RFC 9881; OpenSSL>=3.5)."},
    # "depends" is the weakest verdict, so the hand rules above get to decide first.
    {"id": "spec-depends", "when": {"spec_status": ["depends"], "library_kind": "primitive"},
     "class": "needs_review", "ready": False, "confidence": "low", "facts": [],
     "fix": "{family_fix}"},

    # ---- interoperable code in a protocol the tables don't know: don't guess
    {"id": "interop-unknown", "when": {"interop": True, "spec_status": [None]},
     "class": "needs_review", "ready": False, "confidence": "low", "facts": [],
     "fix": "This looks like an implementation of an interoperable protocol or format ({interop}) that the "
            "classifier has no entry for. Find the spec: if it defines a PQ algorithm, add it (change_code); "
            "if the peer or spec fixes the algorithm, it is blocked."},

    # ---- the project already has a PQ path next to this classical one
    {"id": "has-pq-keygen", "when": {"context": ["file_has_pq"], "library_kind": "primitive",
                                     "operation_in": ["keygen"], "not_context": ["x509_issuer"],
                                     "algorithm_not_in": KEX_ALGS},
     "class": "change_code", "ready": True, "confidence": "medium", "facts": ["pyca_pq"],
     "fix": "The project already has an ML-DSA/ML-KEM path. Make it the default for new keys here."},
    {"id": "has-pq-legacy", "when": {"context": ["file_has_pq"], "library_kind": "primitive",
                                     "operation_in": ["load", "verify", "sign"], "algorithm_not_in": KEX_ALGS},
     "class": "blocked_protocol", "ready": True, "confidence": "low", "facts": ["pyca_pq"],
     "fix": "The project already supports a PQ algorithm; this classical path stays for existing keys "
            "and peers. Check that PQ is preferred where the project gets to choose."},

    # ---- round 6b: no protocol evidence at all. On fresh code (v7) the own-* rules below were right 6
    # times and wrong 30 when nothing named the protocol: most classical crypto sits inside some
    # protocol (often a non-IETF one, e.g. libp2p), so "you own it" was a guess. Abstain and report the
    # own-* answer as best_guess. Decided 2026-12-07 AFTER seeing v7, so v7 is not a clean test of it.
    # Round 10: the file both produces and consumes (signs and verifies, or encrypts and decrypts)
    # through the same library and names no standard. That is what a protocol the project runs on
    # both ends looks like (Salt's master/minion RSA, salt/crypt.py), but it is also what a library
    # implementing both ends of someone else's protocol looks like: py-libp2p (v7), HAP-python and
    # the AWS Encryption SDK (v8) match the same signal and are blocked. Committing to change_code on
    # it gained 18 right on v9 Salt and cost 30 wrong on v7/v8/asyncssh, so it stays needs_review and
    # only tells the reviewer what was seen. v9 is tuned on from here.
    # Round 11: own protocol. The project describes itself as a system or tool, not as a library,
    # implementation, client, SDK or protocol (Attributor.own_system), nothing names a protocol, and
    # this file both produces and consumes (closed loop) or produces (sign/keygen). That is the
    # labeling guide's "own protocol": the project defines the format and ships producer and consumer.
    # The round 10 closed-loop signal alone was wrong on py-libp2p, HAP-python, the AWS Encryption SDK
    # and asyncssh; all four describe themselves as implementations/libraries, so this does not fire.
    # Round 12 (2026-12-09): own_system is now code evidence. The project ships two or more programs
    # of its own and holds no wire-format schema; the description can only veto. HAP-python, the
    # Encryption SDK, asyncssh, nkeys and Telethon ship no programs; py-libp2p, Autobahn and Telethon
    # carry .proto/.fbs/.tl schemas. Produce-only code also needs its consumer (verify/encrypt) in the
    # same project: a key made for an outside party (cloud-init's Azure transport cert) has none.
    {"id": "own-protocol", "when": {"own_system": True, "library_kind": "primitive", "spec_status": [None],
                                    "closed_loop": True},
     "class": "change_code", "ready": True, "confidence": "medium", "facts": ["pyca_pq", "pycryptodome_pq"],
     "fix": "This project ships {own} and no wire-format schema, this file both creates and checks these "
            "signatures/ciphertexts ({loop}), and nothing names an outside protocol: you control both ends. Move to ML-DSA-65 / hybrid X25519+ML-KEM-768 "
            "(cryptography>=48) behind a version flag so old and new components can talk during the rollout."},
    {"id": "own-protocol-produce", "when": {"own_system": True, "library_kind": "primitive", "spec_status": [None],
                                            "operation_in": ["sign", "keygen"], "algorithm_not_in": KEX_ALGS,
                                            "consumer_in_repo": True},
     "class": "change_code", "ready": True, "confidence": "low", "facts": ["pyca_pq", "pycryptodome_pq"],
     "fix": "This project ships {own} and no wire-format schema, creates these keys/signatures here and "
            "consumes them elsewhere in the repo ({consumer}), and nothing names an outside protocol. Switch "
            "to ML-DSA-65 (cryptography>=48); whatever verifies them must accept ML-DSA too."},
    {"id": "no-protocol-evidence-closed-loop", "when": {"closed_loop": True, "library_kind": "primitive",
                                                        "spec_status": [None]},
     "class": "needs_review", "ready": False, "confidence": "low", "facts": [],
     "fix": "Nothing around this code names a protocol or standard, and this file both creates and checks "
            "these signatures/ciphertexts ({loop}). If only your own software (e.g. your server and your "
            "agents) speaks this format, you control both ends: move it to ML-DSA-65 / hybrid ML-KEM-768 "
            "(cryptography>=48) behind a version flag (change_code). If other implementations speak it "
            "too (a published or de-facto protocol), it is blocked on that protocol."},
    {"id": "no-protocol-evidence", "when": {"library_kind": "primitive", "spec_status": [None]},
     "class": "needs_review", "ready": False, "confidence": "low", "facts": [],
     "fix": "Nothing around this code names a protocol or standard. If only this project creates and "
            "checks these keys/ciphertexts, switch to ML-DSA/ML-KEM (cryptography>=48) yourself; if another "
            "party or a spec (including non-IETF specs) decides the algorithm, it is blocked on them."},

    # ---- the project's own crypto (reached only with some protocol evidence, or as best_guess)
    {"id": "own-x509", "when": {"context": ["x509_issuer"], "library_kind": "primitive"},
     "class": "change_code", "ready": True, "confidence": "low", "facts": ["pyca_pq", "webpki"],
     "fix": "Issue ML-DSA certificates with cryptography>=49 (X.509 ML-DSA signing). Works for private PKI "
            "whose verifiers accept ML-DSA; public WebPKI does not yet."},
    {"id": "own-kex", "when": {"library_kind": "primitive", "algorithm_in": KEX_ALGS},
     "class": "change_code", "ready": True, "confidence": "medium", "facts": ["pyca_pq", "pycryptodome_pq", "openssl35_hybrid_tls"],
     "fix": "Replace with a hybrid KEM: X25519 + ML-KEM-768 via cryptography>=48 "
            "(hazmat.primitives.asymmetric.mlkem), or HPKE with ML-KEM in PyCryptodome>=4.7. If this is a TLS "
            "handshake you wrote yourself, use the ssl module on OpenSSL>=3.5 (X25519MLKEM768 by default) instead."},
    {"id": "own-kex-op", "when": {"library_kind": "primitive", "operation_in": ["key_exchange", "encrypt", "decrypt"]},
     "class": "change_code", "ready": True, "confidence": "medium", "facts": ["pyca_pq", "pycryptodome_pq"],
     "fix": "Replace RSA/EC key transport with ML-KEM-768 (hybrid with X25519) plus an AEAD, e.g. HPKE."},
    {"id": "own-sig", "when": {"library_kind": "primitive"},
     "class": "change_code", "ready": True, "confidence": "medium", "facts": ["pyca_pq", "pycryptodome_pq"],
     "fix": "Switch to ML-DSA-65 (cryptography>=48 hazmat.primitives.asymmetric.mldsa, or PyCryptodome>=4.7 "
            "Crypto.Signature.mldsa). Stored keys/signatures and every verifier must move too, so plan a "
            "dual-signing or versioned period."},
    {"id": "protocol-lib", "when": {"library_kind": ["protocol", "unknown-lib"]},
     "class": "upgrade_library", "ready": False, "confidence": "low", "facts": [],
     "fix": "The algorithm is chosen inside this dependency. Check whether a release offers a PQ or hybrid "
            "option; if not, it is blocked on that project."},
    {"id": "default", "when": {},
     "class": "needs_review", "ready": False, "confidence": "low", "facts": [],
     "fix": "Unknown library or context. Review by hand: if the code picks the algorithm itself, switch to "
            "ML-DSA/ML-KEM via cryptography>=48."},
]

# One question per needs_review rule: the single fact a person has to supply so the finding can be
# classified. Shown with the finding (text, markdown, SARIF, JSON "question").
QUESTIONS = {
    "spec-conflict": "This code cites both {family} and {conflict}. Which of the two does this call actually "
                     "implement?",
    "spec-unknown": "Which specification defines this format ({interop}), and does it define a post-quantum "
                    "algorithm yet?",
    "spec-depends": "Who checks these certificates or signatures: only systems you run (a private PKI), or "
                    "outside clients such as browsers or a public CA?",
    "interop-unknown": "Does an independent implementation have to read what this code produces ({interop})? "
                       "If so, which spec does it follow?",
    "no-protocol-evidence-closed-loop": "Is your own software the only thing that creates and checks these "
                                        "signatures or ciphertexts, or does another implementation, a device or "
                                        "a spec also have to accept them?",
    "no-protocol-evidence": "Do you control every program that checks or produces these keys and signatures, "
                            "or does an outside party (a service, a device, a peer, a spec) decide the algorithm?",
    "default": "Which library or protocol does this call belong to, and who chooses its algorithm?",
}


CLASS_LABELS = {
    "change_code": "change your code",
    "upgrade_library": "upgrade a library",
    "blocked_protocol": "blocked on protocol/peer",
    "already_hybrid": "already hybrid",
    "needs_review": "needs review (protocol unclear)",
}

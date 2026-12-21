# Changelog

All notable changes to PQC Sentinel are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow
[Semantic Versioning](https://semver.org/). Before 1.0, a minor version may change the
CLI, the JSON report or the migration classes.

## [Unreleased]

## [0.1.4] - 2026-12-21

Opt-in LLM classifier (experimental) and review questions for `needs_review` findings. The rule
classifier stays the default and is unchanged.

### Added

- `needs_review` findings now carry a `question`: what a person has to answer to settle the class
  (JSON `question`, shown in text, Markdown and SARIF output).
- Experimental `--classifier llm`: a model re-classifies findings from the code around them and the
  project's README/docs, citing quotes as `evidence`. Unverifiable quotes or low confidence turn the
  answer into `needs_review`; failures keep the rule answer. Works with any OpenAI-compatible
  endpoint (default: Gemini's free tier, key in `GEMINI_API_KEY`) or the Anthropic API. Off by
  default; it sends source code to the provider. `--llm-dry-run` sizes a run without sending
  anything. Default model `gemini-3.5-flash`. Findings that keep the rule answer because the model
  call failed are marked `classified_by: rules-fallback` in every output.
  One run on the locked test set (self-labeled; prompt written after seeing the rules' errors there):
  85.2% right / 2.7% needs review / 12.1% wrong, against the rules' 29.5% / 30.2% / 40.3%.
- GitHub Action inputs `classifier`, `gemini-api-key`, `llm-model`, `llm-min-interval`. Without a
  key (fork PRs), the Action warns and uses the rules.

## [0.1.3] - 2026-12-09

Two classifier changes. The OpenPGP fix below removes every wrong answer the last untuned run
found (v12-fresh, 14 unseen projects, on 0.1.2: detector 80.1% recall / 94.8% precision,
classifier 47.5% right / 30.5% needs review / 22% wrong). That set is tuned-on now, so **no fresh,
untuned number exists for this release.**

### Changed

- Classifier: OpenPGP code built on primitives is now `change_code` (new rule `openpgp-impl`)
  when the project makes OpenPGP keys or signatures itself, as PGPy does. Such a project
  implements the format, RFC 9980 defines ML-DSA/ML-KEM composites for it, and the key holders
  are its own users. `openpgp-own` (`blocked_protocol`) now only covers code that parses and
  verifies material someone else's tool made, such as securesystemslib's `_gpg`. On the
  v12-fresh set this fixes all 31 wrong answers (all PGPy): 48.6% right / 29.9% needs review /
  21.5% wrong becomes 70.1% / 29.9% / 0%. v12-fresh is tuned-on from now on, so that number is
  not a fresh estimate (`ground-truth/round13/RESULTS.md`).
- Classifier: "this project owns its protocol" (rules `own-protocol`, `own-protocol-produce`,
  `own-system-ca`) is now decided from the repository, not from the package description. The
  project must ship two or more programs of its own (console scripts or installed scripts in its
  own package, not examples, demos or tests) and hold no wire-format schema (`.proto`, `.fbs`,
  `.tl`, `.asn1`, ...). The description can only veto it (library, implementation, SDK, client,
  protocol...). `own-protocol-produce` (sign/keygen) also needs the consumer (verify/encrypt)
  somewhere in the same project. No class changed on any ground-truth set or on 13 extra
  whole-repository scans. With every description rewritten to "system", the old check gave 58
  more wrong answers and the new one 5 (`ground-truth/round12/RESULTS.md`). These sets are all
  tuned-on, so this shows no regression, not accuracy on new code.

## [0.1.2] - 2026-12-09

The scanner now finds crypto in native OpenSSL calls, crypto command-line tools and a dozen more
libraries, and the classifier commits to "change your code" for a project's own protocol when the
project describes itself as a system rather than a library. **No fresh, untuned number exists for
this release.** The last untuned run (v11-fresh, 13 unseen projects, on `main` at `c01895e`
before the round 11 changes) gave 69.8% detection recall / 95.0% precision, and the classifier
20% right / 67% needs review / 13% wrong. The round 11 fixes were written against that set's
misses, so its 99.1% / 98.6% afterwards is a tuned-on number, not a measurement
(`ground-truth/round11-detection/RESULTS.md`, `ground-truth/round11/RESULTS.md`).

### Added

- Scanner: native OpenSSL calls through cffi or ctypes (pyOpenSSL's `_lib.RSA_generate_key_ex`,
  Salt's ctypes `libcrypto.RSA_private_encrypt`, oscrypto), matched on the C symbol name
  (`medium` confidence). Init steps, serialization and certificate parsing are not reported.
- Registry: pyOpenSSL's object API (`X509.sign`, `X509Req.sign`, `CRL.export`,
  `Context.use_privatekey[_file]`, `Context.load_tmp_dh`, `Context.set_tmp_ecdh`,
  `Connection.use_privatekey`), eth-account (`Account.from_key`, `sign_transaction`,
  `recover_message`...), securesystemslib (`Signer.sign`, `Key.from_dict`,
  `Key.verify_signature`, gpg functions), awscrt (SigV4a `AwsSigningConfig(V4_ASYMMETRIC)`,
  `awscrt.crypto.EC`), python-xmlsec `sign_binary`/`verify_binary`/`KeysManager`,
  pyXMLSecurity `xmlsec.sign`/`verify`.
- Crypto CLIs: `xmlsec1` (also recognised by its `--privkey-pem`/`--pubkey-cert-pem` flags when
  the binary path is a config value) and `debsign`.
- Registry: signedjson (Matrix), GPGME (`gpg.Context`), pysequoia, sshsig, rfc3161ng,
  `rsa.core.encrypt_int`/`decrypt_int`, EC_KEY setters and libsecp256k1 symbols through ctypes;
  `gpgsm` counts as the gpg CLI.
- Scanner: `super()` in a project subclass of an external key class, methods inherited from that
  class, `namedtuple` tables of key classes, `try: import` / `except ImportError:` fallbacks, and
  registry dicts of up to 64 classes of one family (jwcrypto's JWA). See
  `ground-truth/round11-detection/RESULTS.md`.

### Changed

- Classifier: when a file names no protocol and the project's own package description calls it a
  system, tool, platform, application, service or automation (and not a library, implementation,
  SDK, client, framework, protocol or ecosystem, and names no known protocol), the classifier now
  commits to "change your code" for closed-loop code (rule `own-protocol`), signing/key generation
  (`own-protocol-produce`) and certificate issuance (`own-system-ca`) instead of saying "needs
  review". This fixes Salt's master/minion RSA and Keylime's own signing. Verify-only code still
  says "needs review". The signal is one English sentence, so a project that calls itself a
  "system" while implementing someone else's protocol will get confident wrong answers.

### Fixed

- Scanner: sign/verify inside a function or class named only for ML-DSA/ML-KEM/SLH-DSA is not
  reported (jwcrypto `_RawMLDSA`, dnspython `dnssecalgs/mldsa.py`); Telethon's `cryptg` AES-IGE
  and jwcrypto `JWK(kty="oct")` HMAC keys are no longer reported.
- Classifier: importing `cryptography`'s `pkcs7` module counts as CMS evidence only when the file
  signs or encrypts CMS with it (`PKCS7SignatureBuilder`, `PKCS7EnvelopeBuilder`, `pkcs7_decrypt_*`).
  Reading certs-only `.p7b` bundles is certificate handling: Salt's `salt/utils/x509.py` was
  reported "blocked on protocol" for it and is now "needs review" under the X.509 rules.
- Classifier: code that both signs and verifies (or encrypts and decrypts) and names no standard
  now says so in its "needs review" advice (rule `no-protocol-evidence-closed-loop`), with how to
  tell a protocol you run on both ends from someone else's.
- Scanner: a crypto argv literal with more than 8 elements, or one passed down to a helper
  that runs it, was dropped before reaching `subprocess` (ansible's `gpg --verify`, pysaml2's
  `xmlsec1`). It is now reported where the argv is written; a command a builder function
  returns is still reported where it runs.
- Scanner: a crypto argv passed to a callee the scanner cannot resolve but whose name says it
  runs commands (Salt's `__salt__["cmd.retcode"](cmd)`) counts as run.

### Known issues

- Crypto CLIs run through a project's own runner that rebuilds the argv (mkosi's `run()`,
  cloud-init's `subp()`) are still missed: 1 of 14 on v10-fresh. Boot-signing tools (sbsign,
  ukify, systemd-repart, sq/sop) are not known.
- jwcrypto's `skey.sign(...)` on keys of any type is reported as `ANY`, not RSA/Ed25519.
- Classifier: PyKMIP, Telethon and Autobahn still say "needs review"; JOSE call sites in
  applications (Synapse, py-spiffe) can be classed "upgrade the library" when the protocol is
  what blocks them.
- All labels are still written by the same author as the tool. An outside labeler would make
  every number here mean more.

## [0.1.1] - 2026-12-08

Scans are faster and repeatable, the hybrid check is stricter, and the classifier says "needs
review" more often instead of guessing. On a fresh, self-labeled set of 15 unseen popular
projects: detection 70.3% recall and 91.5% precision; classifier 55.9% right, 32.9% needs
review (`ground-truth/v9-popular/RESULTS.md`).

### Fixed

- Python 3.10: the classifier reads a project's pyproject description without `tomllib`.
- Scanner: a classical key exchange counts as the classical half of an ML-KEM hybrid only when
  ML-KEM runs whenever it runs (same `if`/`elif`/`match` branch or an enclosing one). aioquic's
  `KeyExchange` runs X25519MLKEM768 in one branch and plain X25519, X448 and P-256 in the others;
  all of them were reported as hybrid ("nothing to do"). A method with no ML-KEM of its own still
  borrows from its class, but only if the class runs ML-KEM unconditionally.
- Scanner: scan time and results no longer depend on `PYTHONHASHSEED`. Abstract-value sets were
  truncated in `repr()` order, which lists frozenset members in hash order: asyncssh took 8 s to
  63 s depending on the seed (one run hung for over 15 minutes), and which call name a finding
  reported (so its fingerprint) changed between runs. asyncssh now takes about 7 s for every seed
  and the JSON report is byte-identical across seeds.
- Classifier: an SSH/JOSE context that only a text match turned on (e.g. PyJWT and Authlib parsing
  `ssh-rsa` public keys) yields to the JOSE family the attribution finds; PyJWT and Authlib's JWS
  code no longer gets SSH advice.
- Classifier: `project_text` signals (SSH's `MSG_KEXINIT`, identity-provider URLs) only reach files
  in the same directory or below it. A Google URL in Authlib's docs made its own JOSE code
  "identity provider decides"; Twisted's SSH code made its TLS examples "SSH".
- Classifier: key-exchange algorithms in SSH code outside a kex module (asyncssh `crypto/dh.py`,
  `ec.py`, `ed.py`) get the SSH key-exchange rules (`ssh-kex-alg-legacy` / `ssh-kex-alg-own`)
  instead of the SSH signature rule.
- Classifier: a file's own attribution to a hand-rule family (citing its RFCs, using its library)
  turns that family's hand rules on, as borrowed attributions already did.
- Classifier: DEFLATE/zlib/gzip, HTTP Basic/Digest auth, DNS case and cookie RFCs are neutral
  citations (python3-saml's XML-DSig code was "unknown standard" because it cites DEFLATE).
- `idp-fixed-alg` fix text no longer says "JWS" for certificate findings.

### Changed

- Classifier: JOSE/COSE key wrap and ECDH-ES are "blocked on protocol" (no registered
  post-quantum KEM yet) instead of "change your code".
- README: the accuracy section leads with the v9-popular unseen-15 numbers and says plainly
  that all labels are self-made.
- Migration classifier round 8: more protocol evidence for findings with none of their own.
  Imports of protocol-specific modules (`asn1crypto.cms`, PKCS#7 serialization, `pycose`,
  `dns.dnssec`, Kerberos and OpenPGP libraries, `aiortc`) and `pyasn1_modules.rfcNNNN` count like
  citing the spec; the package's own metadata description (pyproject/setup.cfg/setup.py) is used
  when a file names no protocol; a key loaded inside a key-wrap/key-agreement function is treated
  as a key-exchange key; new rule `cert-verify-only` (certificate/TLS signature verification in a
  project that never issues certificates -> blocked_protocol). On the fresh v8 probe this changed
  nothing (15% correct, 73% needs_review); see `ground-truth/v8-fresh/RESULTS.md`.

### Known issues

- Still missed: pyOpenSSL's native cffi calls, crypto run through command-line tools
  (`xmlsec1`, `gpg`, `ssh-keygen`), web3.py signing, botocore SigV4a, python-tuf.
- A project's own protocol (Salt master/minion RSA) can be classed "blocked on protocol" even
  though the project controls both ends.

## [0.1.0] - 2026-12-07

First public release.

### Added

- `pqc-sentinel scan`: a static analyzer that finds quantum-vulnerable public-key crypto
  (RSA, DSA, finite-field DH, ECDSA/ECDH, X25519/X448, Ed25519/Ed448, EC-based PAKEs) in
  Python code without importing or running it. Whole-project data flow over the AST.
- A library registry covering pyca/cryptography, PyCryptodome, rsa, ecdsa, PyNaCl, paramiko,
  PyJWT, coincurve, cloud KMS clients, PKCS#11, subprocess calls to openssl/gpg/ssh-keygen
  and more, plus a low-confidence structural fallback for libraries it doesn't know.
- A migration classifier that puts each finding in one class (change your code, upgrade a
  library, blocked on protocol/peer, needs review, already hybrid) with a concrete fix and
  dated sources. Library and standards facts were last checked on 2026-12-07.
- Outputs: text, Markdown, JSON, SARIF 2.1.0 and a CycloneDX 1.6 CBOM.
- CI controls: `--fail-on`, `--fail-min-severity`, `--baseline` with line-independent
  fingerprints, and exit codes 0 / 1 / 2.
- A composite GitHub Action that scans, writes the job summary, uploads SARIF to code
  scanning, then enforces `fail-on`.

### Known limits

- Classifying the migration is the weak part: 42% right on four unseen repositories. Treat
  the class as a suggestion to check. See the README and `docs/LIMITATIONS.md`.

[Unreleased]: https://github.com/Ashishkaus04/PQC-Sentinel/compare/v0.1.4...HEAD
[0.1.4]: https://github.com/Ashishkaus04/PQC-Sentinel/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/Ashishkaus04/PQC-Sentinel/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/Ashishkaus04/PQC-Sentinel/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/Ashishkaus04/PQC-Sentinel/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/Ashishkaus04/PQC-Sentinel/releases/tag/v0.1.0

# PQC Sentinel

PQC Sentinel finds public-key cryptography in Python code that a large quantum computer
would break: RSA, DSA, finite-field Diffie-Hellman, ECDSA/ECDH, X25519/X448, Ed25519/Ed448,
and EC-based PAKEs. For each place the code creates, loads or uses such a key, it says
**what it would take to migrate**:

| Class | Meaning |
|---|---|
| **change your code** | Your code picks the algorithm. You can move to ML-KEM / ML-DSA (or a hybrid) yourself, today. |
| **upgrade a library** | A dependency picks the algorithm. Upgrade it or turn on its post-quantum option. |
| **blocked on protocol/peer** | A standard or the other side fixes the algorithm (JWT RS256, WebAuthn, ACME, a blockchain...). Track the standard. |
| **needs review** | The tool can't tell which protocol this belongs to. It shows its evidence and a best guess. |
| **already hybrid** | Classical half of a post-quantum hybrid. Nothing to do. |

Each finding comes with a concrete fix and sources. The library and standards facts behind
the fixes were last checked on 2026-12-07, and they go stale.

Outputs: a readable text report, Markdown (for CI job summaries), JSON, **SARIF 2.1.0** for
GitHub code scanning, and a **CycloneDX 1.6 CBOM** (cryptography bill of materials). It runs
as a CLI or as a GitHub Action.

It is a static analyzer: it parses your code and never imports or runs it. It needs Python
3.10+ and nothing else.

## Quickstart

```bash
pip install pqc-sentinel

pqc-sentinel scan path/to/project --exclude-tests
```

You get a summary, then every finding grouped by class and fix. From a run on paramiko:

```
SUMMARY: 40 finding(s) in 9 file(s)
     18  change your code
     18  blocked on protocol/peer
      4  already hybrid

[ssh-sig-own] 18 finding(s), fix available now, classifier confidence medium
  What to do: Add the ssh-mldsa44-ed25519 key type (enabled in OpenSSH 10.6) using cryptography>=51
  MLDSA44Ed25519PrivateKey. It is still an Internet-Draft and has already changed once, so ship it
  opt-in and keep classical key types for older peers.
  - paramiko/ecdsakey.py:227 in sign_ssh_data()
      ECDSA sign, severity 7, detection high: self.signing_key.sign()
```

More:

```bash
# Everything at once: JSON, SARIF, CBOM and Markdown next to the text report
pqc-sentinel scan . --exclude-tests --json report.json --sarif report.sarif \
    --cbom cbom.cdx.json --markdown summary.md

# One format to stdout (text, markdown, json, sarif, cbom)
pqc-sentinel scan . --format sarif > report.sarif

# Hide heuristic findings (three-argument pow(), runtime JWT algorithms, unknown libraries)
pqc-sentinel scan . --min-confidence medium
```

Run it from the repository root (or pass `--root`) so paths in SARIF and the CBOM are
relative to the repository. Use the newest Python you can: the scanner parses code with the
Python it runs on, so Python 3.9 can't read `match` statements, for example. Files it can't
parse are listed as warnings, never skipped silently.

## Using it in CI

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Scan finished and nothing matched `--fail-on` (the default, `--fail-on none`, never fails) |
| 1 | At least one finding matched `--fail-on` |
| 2 | Error: bad arguments, a path that doesn't exist, an unreadable baseline, or an output that couldn't be written |

`--fail-on` takes class names separated by commas, plus `actionable` (change_code and
upgrade_library) and `any` (everything except already_hybrid). `--fail-min-severity N`
ignores findings below severity N, on a 1 to 10 scale. For example, generating an RSA key
that protects long-lived data is 10, and verifying an Ed25519 signature is 5.

### Only fail on new findings

Most codebases start with findings nobody can fix this week. Save a report once and compare
against it:

```bash
pqc-sentinel scan . --exclude-tests -q --json .pqc-sentinel-baseline.json   # commit this file
pqc-sentinel scan . --exclude-tests --fail-on actionable --baseline .pqc-sentinel-baseline.json
```

Findings are matched by a fingerprint of file, enclosing function, call, algorithm and
operation, not by line number, so edits elsewhere in a file don't make old findings look new.
Moving or renaming the function does.

### GitHub Action

`action.yml` in this repository is a composite action. It installs the scanner in its own
virtualenv, writes SARIF, CBOM, JSON and Markdown into `pqc-sentinel-results/`, puts the
Markdown on the job summary, uploads the SARIF to code scanning, and only then fails the job
if `fail-on` matched, so the alerts are uploaded either way. A workflow ready to copy is in
[`examples/pqc-sentinel.yml`](https://github.com/Ashishkaus04/PQC-Sentinel/blob/main/examples/pqc-sentinel.yml):

```yaml
permissions:
  contents: read
  security-events: write
  actions: read
steps:
  - uses: actions/checkout@v7
  - uses: Ashishkaus04/PQC-Sentinel@v0   # or @v0.1.3 to pin an exact release
    with:
      path: .
      fail-on: none                    # start report-only; later, e.g. "actionable"
```

`@v0` follows the newest 0.x release. Pin `@v0.1.3`, or a commit SHA, if you want the
scanner and its migration facts to change only when you choose. The action installs the
scanner from its own checkout, so the action tag and the scanner version always match.

Inputs: `path`, `exclude-tests` (default true), `min-confidence`, `fail-on`,
`fail-min-severity`, `baseline`, `upload-sarif` (default true), `sarif-category`,
`output-dir`, `python-version` (default 3.13; empty uses the runner's Python). Outputs:
`findings`, `actionable`, `exit-code`, `sarif-file`, `cbom-file`, `json-file`.

Good to know:
- Code scanning on private repositories needs GitHub Code Security.
- In SARIF, "change your code" and "upgrade a library" are warnings with a security severity.
  "Blocked" and "needs review" are notes without one, so they don't show up as critical
  security alerts. "Already hybrid" is not reported.
- The action runs on Linux and macOS runners, not Windows.
- `.github/workflows/ci.yml` tests the package and runs the action on the bundled fixtures.

## How accurate is it?

**Read this first: every label is self-made.** The repositories below were labeled call site
by call site by the same project (with Claude doing the labeling), not by an outside person, and
the same model family writes the scanner, so shared blind spots are likely. An independent
labeler is the missing piece. Until then, treat these as the author's own estimates.

The numbers that mean most are the **first run on repositories the tool had never been tuned
on**. Every set was tuned on afterwards, and re-scoring a tuned-on set says little.

### Latest: 15 unseen popular projects (v0.1.1, 2026-12-08)

[`ground-truth/v9-popular`](https://github.com/Ashishkaus04/PQC-Sentinel/blob/main/ground-truth/v9-popular/RESULTS.md)
labels 24 widely used Python projects. 15 of them (ansible, botocore, docker-py, pyOpenSSL,
pysaml2, python-tuf, python3-saml, Salt, sigstore-python, Twisted, urllib3, web3.py, plus
aiohttp, django and scrapy with no labels, which test only false positives) had never been
labeled or tuned on. Labels were frozen before the run, and the run was scored once.

| Unseen 15 repos | Result |
|---|---|
| Detection recall | **70.3%** (161 of 229 labeled call sites) |
| Detection precision | **91.5%** (15 false positives in 176 scored findings) |
| Migration class right | **55.9%** (90 of 161 detected) |
| Said "needs review" | **32.9%** (53) |
| Wrong | 11.2% (18): right 83% of the time when it commits to an answer |

Where it falls short:
- **Missed crypto:** pyOpenSSL's own cffi calls (0 of 14 found), crypto run through command-line
  tools (`xmlsec1`, `gpg`, `ssh-keygen`), web3.py signing, botocore SigV4a and python-tuf's
  securesystemslib keys.
- **Salt** drags the classifier down: 15 of the 18 wrong answers are Salt's own master/minion
  RSA, which the classifier calls "blocked on protocol" although Salt controls both ends.
  Without Salt, the unseen tier is 74 of 83 right (89%).
- The 9 projects that had been used before for other checks score higher (85.5% recall, 92%
  of classes right). That is the tuned-on number, not the honest one.

**Since then (v0.1.2):** the misses above were fixed against this set, and Salt's own protocol
now gets "change your code", so v9 is tuned-on and no longer a fair score. The last untuned run
was v11-fresh (13 unseen projects, on the code between 0.1.1 and 0.1.2): 69.8% detection recall,
95.0% precision; classifier 20% right, 67% "needs review", 13% wrong. Its misses were then fixed
too, so the 99% recall it shows afterwards is tuned-on, not a measurement. See
[`round11-detection`](https://github.com/Ashishkaus04/PQC-Sentinel/blob/main/ground-truth/round11-detection/RESULTS.md)
and [`round11`](https://github.com/Ashishkaus04/PQC-Sentinel/blob/main/ground-truth/round11/RESULTS.md).

**v0.1.3:** the last untuned run is v12-fresh (14 unseen projects, self-labeled, on v0.1.2):
80.1% detection recall, 94.8% precision; classifier 47.5% right, 30.5% "needs review", 22% wrong.
Every wrong answer was one rule misreading PGPy, an OpenPGP implementation. 0.1.3 fixes that rule,
so v12-fresh is tuned-on now too (70.1% / 29.9% / 0% after the fix, but that gain is one repo).
See [`round13`](https://github.com/Ashishkaus04/PQC-Sentinel/blob/main/ground-truth/round13/RESULTS.md).

### Earlier rounds

Detection, first untuned run per set:

| Set | Repos | Recall | Precision |
|---|---|---|---|
| v2 held-out | fido2, securesystemslib, simplejwt, bit, ssh-audit, acme-tiny | 53.5% (46/86) | 93.2% |
| v3 fresh | trustme, josepy, msal, eth-account | 65.4% (17/26) | 100% |
| v4 fresh | python-nostr, pywebpush, python-keycloak, signxml | 100% (39/39) | 86.7% |

Classification, first untuned run: 42% right on two earlier fresh sets of four repos each
(eciespy, aiortc, python-x3dh, pyHanko; and pyhpke, py-libp2p, endesive, pycose). Most of
those wrong answers were "change your code" for crypto with no protocol named nearby. The
classifier now says "needs review" in that case, which is why its abstain rate went up and its
wrong-answer rate went down.

So treat the inventory as a good starting point that misses things in unfamiliar libraries,
and treat the migration class as a suggestion to check, not a verdict.

## Optional: LLM classifier (experimental)

`--classifier llm` asks a language model to re-classify each finding. It sends the model the code
around the finding, the module's imports, where the function is called, the project's description,
the start of its README and matching lines from its docs. The model has to quote that text as
evidence. A class whose quotes can't be found in what was sent, or that the model marks low
confidence, becomes `needs_review` with the model's guess and a question for you. If a call fails,
the rule classifier's answer is kept.

```bash
export GEMINI_API_KEY=...            # free key from Google AI Studio
pqc-sentinel scan . --classifier llm --llm-min-interval 7
pqc-sentinel scan . --llm-dry-run    # count prompts and tokens, send nothing
# any OpenAI-compatible server, e.g. a local Ollama:
pqc-sentinel scan . --classifier llm --llm-base-url http://localhost:11434/v1 --llm-model qwen3 --llm-api-key-env ""
```

**Privacy: with `--classifier llm`, parts of your code are sent to Google.** With the default backend
(Google's Gemini API), every file with a finding sends Google the code around the finding, the module's imports,
the lines that call the function, the project's description, the first part of the README and matching doc lines.
On the free tier, Google's Gemini API terms say Google uses what you send to improve its products, and human
reviewers may read it. Google's advice is not to send confidential information, so don't use the free tier on code
you can't share. To keep code on your machine, point `--llm-base-url` at a local
model (Ollama example above).

The rule classifier stays the default. It runs offline and sends nothing. The LLM is opt-in and experimental. Answers are
cached in `.pqc-sentinel-llm-cache/`. If a model call fails or gives no answer for a finding, that finding keeps
the rule classifier's answer. Every output then marks it: `RULE FALLBACK` in text, *rule fallback* in Markdown,
a `[Rule fallback: ...]` prefix and `classified_by` in SARIF, `classified_by: rules-fallback` in JSON, and
`summary.llm_fallbacks_to_rules` counts them.

In the GitHub Action, store the key as a repository secret and pass it in:

```yaml
- uses: Ashishkaus04/PQC-Sentinel@v0
  with:
    classifier: llm
    gemini-api-key: ${{ secrets.GEMINI_API_KEY }}
```

Pull requests from forks get no secrets. There the Action warns and runs the rule classifier instead.

**How it compares (one run on the locked test set, Dec 2026, gemini-3.5-flash, prompt llm-v4).** The scores below
are for findings the detector found that have a core label:

| | Right | Needs review | Wrong |
|---|---|---|---|
| Rules, main split (149 findings, 18 repos) | 29.5% | 30.2% | 40.3% |
| LLM, main split | **85.2%** | 2.7% | **12.1%** |
| Rules, held-out repos (38 findings, 9 repos) | 26.3% | 65.8% | 7.9% |
| LLM, held-out repos | **92.1%** | 5.3% | 2.6% |

The LLM gets right the cases the rules can't see, where the algorithm is decided outside the code (a chip's
ROM, a spec body, an identity provider). Caveats, so the number isn't oversold:
- The labels are our own. They were written by an AI session reading code and docs, which is close to what the LLM
  does, and an outside labeler hasn't checked them yet.
- The prompt was written by someone who had seen the rule classifier's errors on this set. The most specific wording
  was taken out before the run, but some leakage can't be ruled out.
- The LLM almost never says "needs review", so when it's wrong it's confidently wrong, often for a whole repo.
- On Gemini's free tier (20 requests a day) a mid-sized repo takes days. A paid key takes minutes.

Full numbers: `ground-truth/v13-locked/RESULTS.md` (Run 2), kept outside this repository.

The rule classifier now also prints a question for each `needs_review` finding (text, Markdown and
SARIF), saying what a person has to answer to settle it.

## Known limits

The full list is in [`docs/LIMITATIONS.md`](https://github.com/Ashishkaus04/PQC-Sentinel/blob/main/docs/LIMITATIONS.md). The main ones:

- Python only. Crypto in C extensions, other languages, config files, or TLS inside HTTP
  clients is out of scope.
- Keys reached through `getattr`, plugin registries, `**kwargs` or code generated at runtime
  are not followed.
- The algorithm is often `ANY` when a generic loader (`load_pem_private_key`) reads a key and
  nothing in the code pins down its type.
- Only what you scan together is "the project". Scan the whole repository, not single files.
- "Already hybrid" is a heuristic: a classical key exchange next to ML-KEM. It does not check
  that the two secrets are actually combined.
- The CBOM lists algorithms, with every call site as evidence, and the libraries that provide
  them. It doesn't yet export keys or certificates as related crypto material, key sizes, or
  curves the scanner can't resolve.
- Facts about libraries and standards are dated 2026-12-07 and will go stale.

## Versioning

Releases follow [Semantic Versioning](https://semver.org/). Before 1.0, a minor version may
change the CLI, the JSON report or the migration classes; see
[`CHANGELOG.md`](https://github.com/Ashishkaus04/PQC-Sentinel/blob/main/CHANGELOG.md). Library and standards facts also change between
releases, so the same code can be classified differently after an upgrade.

## Development

```bash
pip install -e ".[test]"
pytest              # some tests run the fixtures against the real crypto libraries

# Score detection against the ground truth (clone the repos first, see ground-truth/README.md)
python ground-truth/evaluate.py --labels ground-truth/labels.yaml --repos-dir ~/gt-repos --scanner-root .
```

Layout:

```
pqc_sentinel/
  crypto_registry.py, crypto_registry_extra.py   which library calls create, load or use keys (data)
  crypto_scanner.py         whole-project data flow analysis over the AST
  migration_rules.py        dated facts, protocol contexts and ordered rules (data)
  protocol_specs.py, protocol_attribution.py     which protocol a finding belongs to
  migration_classifier.py   applies the rules to each finding
  report.py                 report model, fingerprints, baseline
  reporters/                text, markdown, sarif, cbom
  cli.py                    the pqc-sentinel command
action.yml                  GitHub Action
examples/                   workflow to copy
tests/                      pytest suite, runnable fixtures, SARIF and CycloneDX schemas
docs/LIMITATIONS.md
```

Releasing: bump `__version__` in `pqc_sentinel/__init__.py`, move the `Unreleased` notes in
`CHANGELOG.md` under the new version, merge, then push a tag `vX.Y.Z`.
`.github/workflows/release.yml` tests, builds, publishes to PyPI with trusted publishing,
creates the GitHub release and moves the `vX` tag.

The Python package was called `analysis_engine` before it became installable. Older result
files in `ground-truth/` use that name.

## License

Apache License 2.0. See [`LICENSE`](https://github.com/Ashishkaus04/PQC-Sentinel/blob/main/LICENSE).

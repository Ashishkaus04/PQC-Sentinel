"""CycloneDX 1.6 CBOM (cryptography bill of materials) export.

Layout:
  metadata.component         the scanned project (an application)
  components                 one `cryptographic-asset` (assetType "algorithm") per algorithm and
                             primitive, with every call site as an evidence occurrence; plus one
                             `library` component per crypto library the code calls
  dependencies               project dependsOn libraries; each library `provides` the algorithms
                             it was seen implementing (the 1.6 way to link libraries to crypto)

Every algorithm here is classical, so nistQuantumSecurityLevel is 0. Migration classes are
recorded in each occurrence's additionalContext and summarised in component properties.
Not exported (yet): keys and certificates as related-crypto-material, key sizes, curves
that the scanner does not resolve.
"""

from __future__ import annotations

import re
import uuid
from collections import Counter, OrderedDict
from datetime import datetime, timezone
from pathlib import Path

from pqc_sentinel import __version__
from pqc_sentinel import migration_rules as R

# OIDs of the public-key algorithms (key types) the scanner reports.
OID = {
    "RSA": "1.2.840.113549.1.1.1", "ECDSA": "1.2.840.10045.2.1", "ECDH": "1.2.840.10045.2.1",
    "DSA": "1.2.840.10040.4.1", "DH": "1.2.840.10046.2.1", "X25519": "1.3.101.110",
    "X448": "1.3.101.111", "Ed25519": "1.3.101.112", "Ed448": "1.3.101.113",
}
CURVE = {"X25519": "Curve25519", "Ed25519": "Edwards25519", "X448": "Curve448", "Ed448": "Edwards448",
         "BLS": "BLS12-381", "SPAKE2-Ed25519": "Edwards25519"}
SIG_ALGS = {"ECDSA", "DSA", "Ed25519", "Ed448", "EdDSA", "BLS"}
KEX_ALGS = {"ECDH", "DH", "X25519", "X448", "SPAKE2-Ed25519"}
FUNCTION = {"keygen": "keygen", "load": "other", "sign": "sign", "verify": "verify",
            "encrypt": "encrypt", "decrypt": "decrypt", "key_exchange": "keyderive", "config": "other"}
PYPI = {"pyca/cryptography": "cryptography", "PyCryptodome": "pycryptodome", "rsa": "rsa", "ecdsa": "ecdsa",
        "PyNaCl": "pynacl", "boto3": "boto3", "google-cloud-kms": "google-cloud-kms", "azure-keyvault-keys": "azure-keyvault-keys", "python-pkcs11": "python-pkcs11", "pyOpenSSL": "pyopenssl", "paramiko": "paramiko", "PyJWT": "pyjwt", "jwt": "pyjwt",
        "coincurve": "coincurve", "secp256k1": "secp256k1", "eth_keys": "eth-keys", "jwcrypto": "jwcrypto",
        "authlib": "authlib", "joserfc": "joserfc", "josepy": "josepy", "acme": "acme", "asyncssh": "asyncssh",
        "fastecdsa": "fastecdsa", "starkbank-ecdsa": "starkbank-ecdsa", "M2Crypto": "m2crypto",
        "PGPy": "pgpy", "python-gnupg": "python-gnupg", "spake2": "spake2", "noiseprotocol": "noiseprotocol",
        "py_vapid": "py-vapid", "http_ece": "http-ece", "xmlsec": "xmlsec", "py_ecc": "py-ecc",
        "ed25519": "ed25519", "hvac": "hvac", "sigstore": "sigstore", "python-jose": "python-jose"}


def _primitive(alg: str, op: str) -> str:
    if op in ("sign", "verify"):
        return "signature"
    if op in ("encrypt", "decrypt"):
        return "pke"
    if op == "key_exchange" or alg in KEX_ALGS:
        return "key-agree"
    if alg in SIG_ALGS:
        return "signature"
    return "unknown"     # RSA keygen/load, ANY: the code alone doesn't say what the key is for


CLI_TOOLS = {"openssl", "gpg", "ssh-keygen", "openssl CLI", "gpg CLI", "ssh-keygen CLI"}
_SUFFIX = re.compile(r"\s*\((unknown library, fallback|[^)]*)\)\s*$")


def _library(raw: str):
    """(name, component type, note) for a scanner library label, or None when there is no library."""
    if not raw or raw.startswith("none") or raw == "unknown library (fallback)" or raw.startswith("unknown"):
        return None
    note = ""
    if raw in ("jwt",):
        raw = "PyJWT"
    m = _SUFFIX.search(raw)
    if m:
        note = m.group(1)
        raw = raw[:m.start()]
    if raw in CLI_TOOLS:
        return raw.replace(" CLI", ""), "application", "command-line tool called via subprocess"
    return raw, "library", note


def _slug(s: str) -> str:
    return "".join(ch if ch.isalnum() or ch in "-._" else "-" for ch in s)


def render(report, project_name=None) -> dict:
    name = project_name or Path(report.root).name or "project"
    app_ref = f"app:{_slug(name)}"

    algos = OrderedDict()   # bom-ref -> {alg, prim, entries}
    libs = OrderedDict()    # library -> set of algorithm refs
    for e in report.entries:
        f = e.finding
        alg, prim = f.algorithm.value, _primitive(f.algorithm.value, f.operation)
        ref = f"crypto/algorithm/{_slug(alg)}/{prim}"
        algos.setdefault(ref, {"alg": alg, "prim": prim, "entries": []})["entries"].append(e)
        lib = _library(f.library)
        if lib:
            libs.setdefault(lib, []).append(ref)

    components = []
    for ref, a in algos.items():
        alg, prim, es = a["alg"], a["prim"], a["entries"]
        funcs = sorted({FUNCTION.get(e.finding.operation, "other") for e in es})
        props = {"primitive": prim, "executionEnvironment": "software-plain-ram",
                 "implementationPlatform": "unknown", "cryptoFunctions": funcs,
                 "nistQuantumSecurityLevel": 0}
        if alg in CURVE:
            props["curve"] = CURVE[alg]
        crypto = {"assetType": "algorithm", "algorithmProperties": props}
        if alg in OID:
            crypto["oid"] = OID[alg]
        display = "classical public-key algorithm (decided at runtime)" if alg == "ANY" else alg
        occurrences = []
        for e in es:
            f = e.finding
            occurrences.append({
                "location": e.path, "line": max(f.line, 0), "offset": max(f.column, 0),
                "symbol": f.qualified_call,
                "additionalContext": (f"operation={f.operation}; severity={f.severity}; "
                                      f"detection_confidence={f.confidence}; "
                                      f"migration_class={e.migration_class}; rule={e.cls.rule}; "
                                      f"classified_by={e.cls.classified_by}; "
                                      f"fingerprint={e.fingerprint}"),
            })
        classes = Counter(e.migration_class for e in es)
        properties = [{"name": f"pqc-sentinel:migration_class:{k}", "value": str(v)}
                      for k, v in sorted(classes.items())]
        properties.append({"name": "pqc-sentinel:quantum_vulnerable", "value": "true"})
        components.append({
            "type": "cryptographic-asset", "bom-ref": ref, "name": display,
            "description": f"{alg} used as {prim}" if prim != "unknown" else f"{alg} key handling",
            "cryptoProperties": crypto,
            "evidence": {"occurrences": occurrences},
            "properties": properties,
        })

    for (lib, ctype, note) in libs:
        comp = {"type": ctype, "bom-ref": f"lib:{_slug(lib)}", "name": lib}
        if lib in PYPI:
            comp["purl"] = f"pkg:pypi/{PYPI[lib]}"
        if note:
            comp["description"] = note
        components.append(comp)

    deps = [{"ref": app_ref, "dependsOn": [f"lib:{_slug(lib)}" for (lib, _, _) in libs]}]
    for (lib, _, _), refs in libs.items():
        deps.append({"ref": f"lib:{_slug(lib)}", "provides": sorted(set(refs))})

    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            "tools": {"components": [{"type": "application", "name": "pqc-sentinel", "version": __version__}]},
            "component": {"type": "application", "bom-ref": app_ref, "name": name},
            "properties": [
                {"name": "pqc-sentinel:files_scanned", "value": str(report.files_scanned)},
                {"name": "pqc-sentinel:rules_checked_on", "value": R.CHECKED_ON},
                {"name": "pqc-sentinel:min_confidence", "value": report.min_confidence},
            ],
        },
        "components": components,
        "dependencies": deps,
    }

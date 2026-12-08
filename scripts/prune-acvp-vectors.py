"""Prune NIST ACVP-Server internalProjection.json files to the ML-DSA-65 / ML-KEM-768
groups Palladin uses. Usage: python3 -I scripts/prune-acvp-vectors.py <acvp-json-files-dir> <commit>
"""
import hashlib, json, sys
from pathlib import Path

SOURCE, COMMIT = Path(sys.argv[1]), sys.argv[2]
OUT = Path(__file__).resolve().parent.parent / "vectors" / "acvp"
KEEP = {
    "ML-DSA-keyGen-FIPS204": lambda g: g["parameterSet"] == "ML-DSA-65",
    # Pure external interface and internal (non-mu) interface; Palladin uses neither pre-hash nor external mu.
    "ML-DSA-sigGen-FIPS204": lambda g: g["parameterSet"] == "ML-DSA-65" and not g["externalMu"] and g["preHash"] in ("pure", "none"),
    "ML-DSA-sigVer-FIPS204": lambda g: g["parameterSet"] == "ML-DSA-65" and not g["externalMu"] and g["preHash"] in ("pure", "none"),
    "ML-KEM-keyGen-FIPS203": lambda g: g["parameterSet"] == "ML-KEM-768",
    "ML-KEM-encapDecap-FIPS203": lambda g: g["parameterSet"] == "ML-KEM-768",
}
for name, keep in KEEP.items():
    raw = (SOURCE / name / "internalProjection.json").read_bytes()
    document = json.loads(raw)
    document["testGroups"] = [g for g in document["testGroups"] if keep(g)]
    document["source"] = {
        "repository": "https://github.com/usnistgov/ACVP-Server",
        "commit": COMMIT,
        "path": f"gen-val/json-files/{name}/internalProjection.json",
        "sha256": hashlib.sha256(raw).hexdigest(),
    }
    (OUT / f"{name}.json").write_text(json.dumps(document, indent=1) + "\n")
    print(name, sum(len(g["tests"]) for g in document["testGroups"]))

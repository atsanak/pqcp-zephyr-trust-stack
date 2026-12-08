#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Check the PSA ML-KEM/ML-DSA identifiers against the specification.

1. Every identifier in include/pqcp_zephyr/psa_pqc_ids.h must equal the value
   in SPEC below (PSA Certified Crypto API 1.3 PQC Extension, Beta issue 3,
   and Crypto API 1.4.1 section 10.12).
2. No value may collide with a different identifier of the same kind in the
   TF-PSA-Crypto headers (found through --tf-psa-crypto, $TF_PSA_CRYPTO_DIR or
   the west workspace). If TF-PSA-Crypto defines the same name, the value must
   match ours.
3. The retired provisional values must not reappear in C sources.

Exit 0 when clean, 1 on any finding. Without TF-PSA-Crypto headers step 2 is
reported as skipped, unless --require-tf-psa-crypto is given.
"""

import argparse
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
IDS_HEADER = ROOT / "include" / "pqcp_zephyr" / "psa_pqc_ids.h"

# name -> (kind, value). kind is "key_type" or "alg".
SPEC = {
    "PSA_KEY_TYPE_ML_KEM_KEY_PAIR": ("key_type", 0x7004),
    "PSA_KEY_TYPE_ML_KEM_PUBLIC_KEY": ("key_type", 0x4004),
    "PSA_ALG_ML_KEM": ("alg", 0x0C000200),
    "PSA_KEY_TYPE_ML_DSA_KEY_PAIR": ("key_type", 0x7002),
    "PSA_KEY_TYPE_ML_DSA_PUBLIC_KEY": ("key_type", 0x4002),
    "PSA_ALG_ML_DSA": ("alg", 0x06004400),
    "PSA_ALG_DETERMINISTIC_ML_DSA": ("alg", 0x06004500),
}

# Values this repository used before the specification alignment.
RETIRED = [
    "0x06000E00", "0x06000E01", "0x06000E02",
    "0x06000F00", "0x06000F01", "0x06000F02",
]
RETIRED_SCAN_DIRS = ["src", "drivers", "include", "tests", "samples"]

# Collisions that come from TF-PSA-Crypto itself, not from this repository.
# TF-PSA-Crypto 1.1.1 crypto_extra.h keeps the unused Mbed TLS vendor DSA key
# types on the values the PQC Extension assigns to ML-DSA. Reported, not
# failed, and listed in docs/psa-pqc-alignment.md as an upstream issue.
KNOWN_UPSTREAM = {
    ("PSA_KEY_TYPE_ML_DSA_KEY_PAIR", "PSA_KEY_TYPE_DSA_KEY_PAIR"),
    ("PSA_KEY_TYPE_ML_DSA_PUBLIC_KEY", "PSA_KEY_TYPE_DSA_PUBLIC_KEY"),
}

DEFINE_RE = re.compile(
    r"#\s*define\s+(PSA_(?:KEY_TYPE|ALG)_[A-Z0-9_]+)\s+"
    r"\(\s*\(\s*(psa_key_type_t|psa_algorithm_t)\s*\)\s*(0x[0-9A-Fa-f]+)\s*\)")


def parse_defines(path: Path) -> dict:
    out = {}
    for m in DEFINE_RE.finditer(path.read_text(errors="replace")):
        kind = "key_type" if m.group(2) == "psa_key_type_t" else "alg"
        out[m.group(1)] = (kind, int(m.group(3), 16))
    return out


def find_tf_psa_crypto(arg: str | None) -> Path | None:
    candidates = [arg, os.environ.get("TF_PSA_CRYPTO_DIR"),
                  str(ROOT.parent / "modules" / "crypto" / "tf-psa-crypto")]
    for c in candidates:
        if c and (Path(c) / "include" / "psa" / "crypto_values.h").is_file():
            return Path(c)
    return None


def check(tf_dir: Path | None, require_tf: bool) -> list[str]:
    errors = []
    ours = parse_defines(IDS_HEADER)
    for name, spec in SPEC.items():
        if name not in ours:
            errors.append(f"{name} missing from {IDS_HEADER.name}")
        elif ours[name] != spec:
            errors.append(f"{name} = {ours[name][1]:#x}, specification says {spec[1]:#x}")
    if len({v for v in ours.values()}) != len(ours):
        errors.append("two identifiers in psa_pqc_ids.h share a value")

    if tf_dir is None:
        msg = "TF-PSA-Crypto headers not found"
        if require_tf:
            errors.append(msg)
        else:
            print(f"skipped collision scan: {msg}")
    else:
        theirs = {}
        for h in sorted((tf_dir / "include").rglob("*.h")):
            for name, kv in parse_defines(h).items():
                theirs.setdefault(name, (kv, h))
        for name, kv in ours.items():
            for tname, (tkv, h) in theirs.items():
                if tname == name and tkv != kv:
                    errors.append(f"{name}: TF-PSA-Crypto {h.name} has {tkv[1]:#x}, ours {kv[1]:#x}")
                elif tname != name and tkv == kv and (name, tname) in KNOWN_UPSTREAM:
                    print(f"upstream conflict (documented): {name} {kv[1]:#x} "
                          f"is also {tname} in {h.name}")
                elif tname != name and tkv == kv:
                    errors.append(f"{name} {kv[1]:#x} collides with {tname} in {h.name}")
        print(f"scanned {len(theirs)} TF-PSA-Crypto identifiers in {tf_dir}")

    for d in RETIRED_SCAN_DIRS:
        for f in (ROOT / d).rglob("*.[ch]"):
            text = f.read_text(errors="replace")
            for v in RETIRED:
                if re.search(re.escape(v), text, re.IGNORECASE):
                    errors.append(f"retired provisional id {v} in {f.relative_to(ROOT)}")
    return errors


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--tf-psa-crypto")
    ap.add_argument("--require-tf-psa-crypto", action="store_true")
    args = ap.parse_args()
    errors = check(find_tf_psa_crypto(args.tf_psa_crypto), args.require_tf_psa_crypto)
    for e in errors:
        print(f"FAIL: {e}")
    print("psa pqc ids: " + ("FAIL" if errors else "PASS") + f" ({len(SPEC)} spec ids)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())

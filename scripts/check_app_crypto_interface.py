#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Check that applications reach ML-KEM and ML-DSA through PSA only.

Zephyr applications should use one crypto interface, the PSA Crypto API.
This check fails if any sample calls the module's backend API
(pqcp_mlkem_*() or pqcp_mldsa_*()). Samples listed in ALLOWED are
experimental application layers that still call the backend; the list may
only shrink (--check compares it with the baseline count).

It also inventories backend calls in the experimental layers under src/
(runtime, channel, edge and the experimental fleet, sovereign
and adaptive families) so their migration can be
tracked, and prints the count per layer.
"""

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CALL = re.compile(r"\bpqcp_ml(?:kem|dsa)_\w+\s*\(")
BASELINE = ROOT / "scripts" / "app_crypto_interface_baseline.json"
LAYERS = ["runtime", "channel", "edge", "fleet", "sovereign", "adaptive"]


def strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


def sample_calls() -> dict:
    out = {}
    for f in sorted((ROOT / "samples").rglob("*.[ch]")):
        hits = CALL.findall(strip_comments(f.read_text(errors="replace")))
        if hits:
            out[str(f.relative_to(ROOT))] = len(hits)
    return out


def layer_calls() -> dict:
    out = {}
    for layer in LAYERS:
        n = 0
        for d in (ROOT / "src" / layer, ROOT / "src" / "experimental" / layer):
            for f in d.rglob("*.c") if d.is_dir() else []:
                n += len(CALL.findall(strip_comments(f.read_text(errors="replace"))))
        out[layer] = n
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="fail on regressions")
    ap.add_argument("--update", action="store_true", help="rewrite the baseline")
    args = ap.parse_args()

    samples = sample_calls()
    layers = layer_calls()
    base = json.loads(BASELINE.read_text()) if BASELINE.is_file() else {}
    allowed = base.get("allowed_samples", {})

    errors = []
    for path, n in samples.items():
        if path not in allowed:
            errors.append(f"{path}: {n} backend call(s); use the PSA Crypto API")
        elif n > allowed[path]:
            errors.append(f"{path}: {n} backend calls, baseline {allowed[path]}")
    for layer, n in layers.items():
        if n > base.get("layers", {}).get(layer, n):
            errors.append(f"src/{layer}: {n} backend calls, baseline {base['layers'][layer]}")

    for layer, n in layers.items():
        print(f"src/{layer}: {n} backend call(s) left to migrate")
    print(f"samples using the backend API: {len(samples)} "
          f"({', '.join(samples) if samples else 'none'})")

    if args.update:
        BASELINE.write_text(json.dumps({"allowed_samples": samples, "layers": layers},
                                       indent=2, sort_keys=True) + "\n")
        print(f"wrote {BASELINE.relative_to(ROOT)}")
        return 0
    for e in errors:
        print(f"FAIL: {e}")
    print("app crypto interface: " + ("FAIL" if errors else "PASS"))
    return 1 if (errors and args.check) or errors else 0


if __name__ == "__main__":
    sys.exit(main())

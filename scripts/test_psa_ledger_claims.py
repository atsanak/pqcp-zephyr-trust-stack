#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Tests for the PSA-path claim evaluators in generate_assurance_ledger.py.

Each claim is fed a passing transcript, then a transcript with one result
weakened, through a real release-check transcript manifest.
"""

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import generate_assurance_ledger as gal  # noqa: E402

HOST = """PSA ML-KEM host tests: 72 passed, 0 failed
ML-DSA-87 differential vs TF-PSA-Crypto: 32 cases, 32 public keys equal, 32 signatures equal, 32 cross-verified
PSA ML-DSA host tests: 68 passed, 0 failed
suite test_suite_psa_crypto_mlkem: 0 of 16 cases failed
PASS: release build has no test hook
psa host: PASS
"""
CT = "".join(
    f"PQCP_CT_TRACE_RESIDUE_KEY alg=MLKEM-768-PSA target=x86_64 opt={o} regions=48 "
    f"regions_with_key_words=0 key_word_hits=0 writers=none\n"
    f"PQCP_CT_TRACE PASS alg=MLKEM-768-PSA opt={o} regions=48 groups=8 "
    f"channels=pc,addr,line,div distinct=1 bits=0.00 miss_bound_95=0.062\n"
    for o in ("default", "speed", "debug"))
FAULT = ("PQCP_FAULT_CAMPAIGN variant=plain sites=420 kem_fo_bypass=0 sig_verify_bypass=6 "
         "detected_boot=0 detected_runtime=0 fail_safe=99 corrupt=10 no_effect=198 crash=85 "
         "timeout=22 harness_error=0 controls_ok=6/6 timing=at-boot exploitable_sites=6\n")
APP = "samples using the backend API: 0 (none)\napp crypto interface: PASS\n"

CASES = {
    "psa.mlkem_driver_acvp": ("psa host tests", HOST, ("72 passed", "70 passed")),
    "psa.mldsa_differential": ("psa host tests", HOST,
                               ("32 signatures equal", "31 signatures equal")),
    "psa.ct_trace_dispatch": ("ct trace psa", CT,
                              ("PQCP_CT_TRACE PASS alg=MLKEM-768-PSA opt=speed",
                               "PQCP_CT_TRACE FAIL alg=MLKEM-768-PSA opt=speed")),
    "psa.residue_decapsulate": ("ct trace psa", CT,
                                ("opt=debug regions=48 regions_with_key_words=0 key_word_hits=0",
                                 "opt=debug regions=48 regions_with_key_words=3 key_word_hits=9")),
    "psa.fault_dispatch": ("fault campaign psa", FAULT, ("kem_fo_bypass=0", "kem_fo_bypass=1")),
    "psa.app_interface_only": ("app crypto interface", APP,
                               ("app crypto interface: PASS", "app crypto interface: FAIL")),
}


def evaluate(claim_id: str, step: str, body: str) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        transcript = Path(tmp) / "t.log"
        transcript.write_text(body)
        manifest = Path(tmp) / "manifest.json"
        manifest.write_text(json.dumps({"transcripts": [{
            "step": step, "transcript_path": "t.log",
            "sha256": hashlib.sha256(body.encode()).hexdigest()}]}))
        spec = {"id": claim_id, "claim": "", "category": "psa", "required": True}
        return gal.psa_claim_evaluators(manifest)[claim_id](spec)


class PsaClaims(unittest.TestCase):
    def test_pass_and_weakened(self):
        for claim_id, (step, body, (good, bad)) in CASES.items():
            with self.subTest(claim=claim_id):
                self.assertEqual(evaluate(claim_id, step, body)["status"], "pass")
                weakened = body.replace(good, bad)
                self.assertNotEqual(weakened, body)
                self.assertNotEqual(evaluate(claim_id, step, weakened)["status"], "pass")

    def test_missing_transcript_fails(self):
        result = evaluate("psa.fault_dispatch", "some other step", FAULT)
        self.assertNotEqual(result["status"], "pass")


if __name__ == "__main__":
    unittest.main()

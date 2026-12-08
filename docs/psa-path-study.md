# Assurance through the PSA path

Question: when ML-KEM and ML-DSA are reached through the PSA Crypto API
(TF-PSA-Crypto core, key slots, policy, driver dispatch, PQCP drivers), do
the properties this module already shows for the direct path still hold, and
what does the PSA layer cost?

The hypotheses below were written before any PSA-path measurement. Results
are filled in from the runs that test them, including any that fail.

## Hypotheses

| Id | Hypothesis | How it is tested |
|---|---|---|
| P1 | ACVP ML-KEM keyGen and encapsulation vectors pass through `psa_import_key`, `psa_export_public_key` and `psa_encapsulate`, and decapsulation through the seed-form key agrees with the ACVP expanded key. | `scripts/run_psa_host_tests.py` (host, TF-PSA-Crypto patched) |
| P2 | ML-DSA-87 signing through the PQCP driver is byte-identical to TF-PSA-Crypto's own mldsa-native build for deterministic pure ML-DSA, and each side verifies the other's signatures. | same, `test_psa_mldsa` differential |
| P3 | For a fixed key, `psa_decapsulate` leaves an identical trace for every ciphertext (valid or corrupted) on every channel the TCG plugin observes (pc, data address, cache line, division), at `-Os`, `-O2` and `-Og`: the PSA core and dispatch add no secret-dependent behaviour. | `run_ct_trace_checks.py --alg mlkem-psa` on qemu_x86_64 |
| P4 | No word of the expanded decapsulation key, which the driver re-derives from the seed for each call, is left in memory after `psa_decapsulate` returns. | same run with `--residue` |
| P5 | Storing only the 64-byte seed makes `psa_decapsulate` cost roughly one extra key generation (between 1.5x and 2.5x the direct decapsulation), and `psa_encapsulate` from a public key stays within 25% of direct encapsulation. | basic KEM sample, `psa` vs `primitive` metrics |
| P7 | Single-instruction faults (skip, inverted branch) in the PSA core and driver wrappers (`psa_decapsulate`, `pqcp_mlkem_psa_decapsulate`, `psa_verify_message` (with the inlined `psa_verify_internal`), `psa_sign_verify_check_alg`, `pqcp_mldsa_psa_verify_message`, `mldsa_verify`) can turn a rejected ML-DSA signature into an accepted one, as status-check faults do on the direct path, but cannot produce an ML-KEM Fujisaki-Okamoto bypass, because that comparison sits inside mlkem-native and not in the wrappers. | `run_fault_campaign.py --app psa` |
| P6 | The two drivers add tens of kilobytes of ROM, because each carries its own mlkem-native or mldsa-native build next to the module backend. | build size comparison |

A hypothesis that fails stays in this table with its result. P7's target
list was corrected before its first complete run: `psa_verify_internal` is
inlined into `psa_verify_message` in this build, so the campaign targets
`psa_sign_verify_check_alg` instead.

## Results (2026-12-08)

All runs: Zephyr 4.5.0, SDK 1.0.1 (GCC 14.3), TF-PSA-Crypto 1.1.1 with
`zephyr/patches` applied, `qemu_x86_64`; host runs with Apple clang.

| Id | Result | Evidence |
|---|---|---|
| P1 | **Confirmed.** 72/72 PSA-level ML-KEM checks, including ACVP keyGen (import `d \|\| z`, export `ek`) and encapsulation (`psa_encapsulate` with test-only fixed coins) for all three parameter sets; decapsulation through the seed-form key equals decapsulation with the ACVP expanded `dk`. The TF-PSA-Crypto suite from patch 0006 passes 16/16. The build without test hooks has no hook symbol. | `run_psa_host_tests.py` |
| P2 | **Confirmed.** 32/32 seeds and message lengths: ML-DSA-87 public keys and deterministic signatures byte-identical to TF-PSA-Crypto's mldsa-native build, 32/32 cross-verified, modified signatures rejected by both. ACVP ML-DSA sigVer vectors (which carry a context) pass against the driver's mldsa-native build. | same |
| P3 | **Confirmed.** `psa_decapsulate`: 8 keys x 6 ciphertexts, PASS at `-Os`, `-O2`, `-Og`, one distinct trace per key on pc, address, line and division (95% miss bound 0.062). Cross-key traces differ (8 distinct), which is public: the matrix comes from the public seed. At `-Og` one division appears in every region, the same count everywhere. | `run_ct_trace_checks.py --alg mlkem-psa --residue` |
| P4 | **Confirmed** after a harness correction. 0 key-word hits in 48/48 regions at all three levels for the secret parts of the expanded key (`dk_pke`, `z`). The first run printed the whole `dk` as secret and reported 14,208 hits: all of them were the public key `ek` embedded in `dk` (288 words of packed `t-hat` plus 8 words of `rho` per region), which the driver leaves on its stack because it is public. Shared-secret words in the Keccak state: 40/48 regions, the same as the direct path. | same |
| P5 | **Confirmed for decapsulation.** Instructions per region: `psa_decapsulate` 1,361,939-1,363,959 at `-Os` against 813,804-814,718 for direct decapsulation, 1.67x; 1.67x at `-O2` (1,315,348 vs 786,918) and at `-Og` (1,622,818 vs 973,867). The extra cost is the per-call key expansion from the seed plus the PSA core. Encapsulation from a public key was not separately measured; the samples' QEMU wall-clock numbers are too coarse to settle it. | trace `insns/region` |
| P6 | **Confirmed.** x86_64 `-Os` object text: ML-KEM driver 1.5 KB + its mlkem-native build 18.6 KB (three levels); ML-DSA driver 2.3 KB + mldsa-native 31.9 KB. The module's single-level backends are 11.0 KB and 17.5 KB. Both drivers add about 54 KB, mostly a second copy of each library. | object sizes |
| P7 | **Confirmed.** 420 sites, calibrated (6/6 controls): 0 ML-KEM Fujisaki-Okamoto bypasses; 6 ML-DSA verification bypass sites, all in TF-PSA-Crypto's `psa_verify_message` (status propagation: two inverted branches, two skipped tests, one inverted `cmove`, one skipped move), none in `pqcp_mlkem_psa_decapsulate`, `pqcp_mldsa_psa_verify_message`, `mldsa_verify` or `psa_decapsulate`. | `run_fault_campaign.py --app psa` |

### What this adds

- The relational trace, residue scan and fault campaign now cover the full
  PSA call, not only the primitive: core entry, key-slot lookup, policy check,
  dispatch, driver, wipe and the import of the shared secret as a key.
- Seed-only key storage costs about two thirds more per decapsulation and
  removes the expanded private key from long-lived memory. The residue scan
  checks that the per-call copy is wiped.
- The only single-instruction bypasses the wrappers expose sit in the
  status plumbing of TF-PSA-Crypto's `psa_verify_message`. They are a
  candidate for an upstream hardening discussion (duplicate status checks, as
  this module's `CONFIG_PQCP_FAULT_DUPLICATE` does on the direct path).

### Cortex-M and per-operation cost (2026-12-08)

`run_ct_trace_checks.py --alg mlkem-psa --target cortex-m3|cortex-m4|cortex-m33`
runs the same relational trace of `psa_decapsulate` on mps2/an385, an386 and
an521 (default optimisation). All three pass: 48 regions, no failing site,
one multiply site whose operands vary with the secret but whose latency is
fixed under the documented core model, as on the direct path. Instruction
count is constant per key and varies only across keys (public input).

`--alg mlkem-psa-cost` counts instructions per call with fixed key and
coins (three identical repetitions, which must agree):

| Target | `psa_encapsulate` key pair | `psa_encapsulate` public key | direct enc | `psa_decapsulate` | direct dec |
|---|---|---|---|---|---|
| x86_64 | 1,209,374 | 662,082 | 661,292 | 1,361,589 | 813,615 |
| Cortex-M3 | 2,025,166 | 1,082,016 | 1,080,460 | 2,264,858 | 1,320,734 |
| Cortex-M4 | 2,020,706 | 1,076,814 | 1,075,258 | 2,257,171 | 1,312,304 |
| Cortex-M33 | 2,025,166 | 1,082,016 | 1,080,460 | 2,264,858 | 1,320,734 |

Encapsulating to a public key through PSA costs the same as the direct call
(about 800 to 1,600 instructions of PSA core and dispatch, 0.1%). Encapsulating
with a key-pair key costs about 1.85x, and decapsulation about 1.7x, because
the driver re-derives the expanded key from the stored seed on every call.
A sender normally holds only the peer's public key, so the seed-only
storage cost falls on the receiver.

### Limits

The fault results are QEMU x86_64 only. Host results come from Apple clang. Fault model: one permanent skip or
inverted branch at boot. The ML-DSA differential covers ML-DSA-87, the only
parameter set TF-PSA-Crypto builds.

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
| P7 | Single-instruction faults (skip, inverted branch) in the PSA core and driver wrappers (`psa_decapsulate`, `pqcp_mlkem_psa_decapsulate`, `psa_verify_message`, `psa_verify_internal`, `pqcp_mldsa_psa_verify_message`, `mldsa_verify`) can turn a rejected ML-DSA signature into an accepted one, as status-check faults do on the direct path, but cannot produce an ML-KEM Fujisaki-Okamoto bypass, because that comparison sits inside mlkem-native and not in the wrappers. | `run_fault_campaign.py --app psa` |
| P6 | The two drivers add tens of kilobytes of ROM, because each carries its own mlkem-native or mldsa-native build next to the module backend. | build size comparison |

A hypothesis that fails stays in this table with its result.

## Results

Filled in below from the runs.

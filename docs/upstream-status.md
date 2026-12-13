# Upstream status

Where each piece of the PSA path stands. "Local" means it exists only in this
repository; nothing below has been proposed upstream yet.

## TF-PSA-Crypto patch series (`zephyr/patches/tf-psa-crypto`)

Applied to the Zephyr fork of TF-PSA-Crypto 1.1.1 with `west patch apply`.
Each patch is sized to be one reviewable upstream pull request. Patches
0001-0006 are the ML-KEM series the maintainer asked for. Patches 0007-0009
are a bridge for ML-DSA: TF-PSA-Crypto is integrating ML-DSA itself, so they
are offered as input (identifiers, the sign-message rule for pure ML-DSA, the
DSA key-type conflict) rather than as a competing implementation.

| Patch | Content | State | Upstream link |
|---|---|---|---|
| 0001 | ML-KEM key types, `PSA_ALG_ML_KEM`, KEM category, `PSA_ALG_IS_KEY_ENCAPSULATION` | local | - |
| 0002 | `PSA_WANT_ALG_ML_KEM`, check that a driver declares `MBEDTLS_PSA_ACCEL_ALG_ML_KEM` | local | - |
| 0003 | ML-KEM export sizes, `PSA_ENCAPSULATE_CIPHERTEXT_SIZE`, `_MAX_SIZE`, larger key-export maxima | local | - |
| 0004 | Dispatch of ML-KEM keys and the KEM entry points to the PQCP ML-KEM driver | local (Zephyr-fork shape, like CC3XX) | - |
| 0005 | `psa_encapsulate()` / `psa_decapsulate()` and ML-KEM key-generation sizes | local | - |
| 0006 | `test_suite_psa_crypto_mlkem` (.function/.data), ACVP seeds and negative cases | local | - |
| 0007 | ML-DSA identifiers, HashML-DSA as hash-and-sign, sizes, `PSA_WANT_ALG_ML_DSA`; retires the unused vendor DSA key types that hold the ML-DSA values | local (bridge) | - |
| 0008 | Pure ML-DSA accepted by `psa_sign_message`/`psa_verify_message` and refused by the hash interface; ML-DSA key-generation sizes | local (bridge) | - |
| 0009 | Dispatch of ML-DSA keys and signatures to the PQCP ML-DSA driver | local (bridge) | - |

How they are tested: `scripts/run_psa_host_tests.py` applies all six to
a clean export of the pinned TF-PSA-Crypto, builds it on the host with the
driver, runs the PSA-level tests and runs suite 0006 through
`scripts/tf_psa_suite_shim.py`, because the Zephyr fork ships without the
TF-PSA-Crypto test framework. It also builds the library with ML-KEM disabled
under `-Werror`, so the series cannot break builds that do not use it.

Plan-of-record difference: the strategy named the configuration option
`TF_PSA_CRYPTO_PQCP_MLKEM_ENABLED`, mirroring ML-DSA. That option means
"build mldsa-native inside libtfpsacrypto". This driver is external, so the
series follows the accelerator-driver convention instead (`PSA_WANT_ALG_ML_KEM`
plus `MBEDTLS_PSA_ACCEL_ALG_ML_KEM`). The name stays free for a future
in-tree integration of mlkem-native.

On TF-PSA-Crypto `development` (9cf5b1c, 2026-12-11) patches 0005 and 0006 still apply; 0001 to 0003 need a context rebase and 0004 must move to the Jinja dispatch templates (`scripts/data_files/driver_templates/`).

## Driver (`drivers/psa/pqcp_mlkem`)

| Item | State |
|---|---|
| Layout of `zephyrproject-rtos/tf-psa-crypto-drivers` (`psa_driver_api/`, `low_level_driver/`, `tests/`) | proposed as draft [zephyrproject-rtos/tf-psa-crypto-drivers#4](https://github.com/zephyrproject-rtos/tf-psa-crypto-drivers/pull/4) under `vendor/pqcp/mlkem` |
| No Zephyr header in `psa_driver_api/` or `low_level_driver/` | checked by the host build |
| License | MIT here; the copy in the drivers PR is BSD-3-Clause, matching `license.rst` there |
| Gerrit review and DCO sign-off (`.gitreview`, `dco.txt` in the drivers repository) | DCO sign-off done in the PR; Gerrit not started, offered in the PR |

## Findings to report upstream

| Finding | Where | State |
|---|---|---|
| Vendor DSA key types `0x7002`/`0x4002` collide with the PQC Extension's ML-DSA key types | TF-PSA-Crypto `include/psa/crypto_extra.h` | fixed on `development` by [Mbed-TLS/TF-PSA-Crypto#912](https://github.com/Mbed-TLS/TF-PSA-Crypto/pull/912) (2026-12-11): DSA types removed, `PSA_KEY_TYPE_ML_DSA_PUBLIC_KEY` = `0x4002`, key pair still the private `TF_PSA_CRYPTO_PSA_KEY_TYPE_ML_DSA_KEY_PAIR` = `0x7002` |
| `PSA_EXPORT_KEY_OUTPUT_SIZE` falls through to `PSA_BITS_TO_BYTES(key_bits)` for unknown asymmetric types (96 bytes for ML-KEM-768) | TF-PSA-Crypto `include/psa/crypto_sizes.h` | fixed for ML-KEM by patch 0003 |
| `PSA_ALG_ML_DSA` has no way to pass an FIPS 204 context string, so the runtime's context-bound signatures (`ctx != ""`) cannot go through PSA | PSA Crypto API 1.4 §10.12 | runtime provider returns `-ENOTSUP` |

## ML-DSA

TF-PSA-Crypto 1.1.1 builds mldsa-native (ML-DSA-87 only) under
`TF_PSA_CRYPTO_PQCP_MLDSA_ENABLED`, but `drivers/pqcp/src/psa_crypto_mldsa.c`
is still empty: no PSA entry point reaches it. This module's ML-DSA driver
(`drivers/psa/pqcp_mldsa`, all three parameter sets, pure and HashML-DSA,
hedged and deterministic) bridges Zephyr applications until TF-PSA-Crypto
exposes its own. The host tests check it against TF-PSA-Crypto's mldsa-native
build: same seeds give byte-identical ML-DSA-87 public keys and deterministic
signatures, and each side verifies the other's signatures.

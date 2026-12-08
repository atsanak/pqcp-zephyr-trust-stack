# Architecture

```
  Zephyr application  ── psa_generate_key / psa_encapsulate / psa_decapsulate
          │              psa_sign_message / psa_verify_message / psa_sign_hash
          ▼
  TF-PSA-Crypto core (Zephyr fork, 1.1.1)
    + zephyr/patches/tf-psa-crypto      key-encapsulation API, ML-KEM and
          │                             ML-DSA identifiers, sizes, dispatch
          ▼  driver dispatch (transparent drivers)
  drivers/psa/pqcp_mlkem                drivers/psa/pqcp_mldsa
    psa_driver_api/   entry points        psa_driver_api/
    low_level_driver/ mlkem-native        low_level_driver/ mldsa-native
          │                                     │
          └──────────── PQ Code Package ────────┘

  Assurance harness (host and QEMU), aimed at the same image
    scripts/run_psa_host_tests.py     patched TF-PSA-Crypto on the host, ACVP,
                                      TF-PSA-Crypto test suite, ML-DSA-87
                                      differential against TF-PSA-Crypto's build
    run_ct_trace_checks.py --alg mlkem-psa   relational trace of psa_decapsulate
    ... --residue                      expanded-key residue after psa_decapsulate
    run_fault_campaign.py --app psa    faults in the PSA core and driver wrappers
    check_app_crypto_interface.py      samples call PSA only
    check_psa_pqc_ids.py               identifiers equal the specification

  Module backend (src/crypto) and experimental application layers
    pqcp_mlkem_* / pqcp_mldsa_*  backend API used by the runtime, channel and
                                 fleet layers and by the direct-path studies;
                                 their remaining calls are counted by
                                 check_app_crypto_interface.py
    runtime_psa_provider_pqcp.c  the runtime's PSA key store on psa_* calls
                                 (CONFIG_PQCP_RUNTIME_PSA_PROVIDER_DRIVERS):
                                 generate, sign, verify, encapsulate,
                                 decapsulate, HKDF and AES-GCM, with private
                                 keys kept inside PSA
```

## Drivers

Both drivers are transparent PSA drivers. They keep the specification key
formats in the key slot: an ML-KEM key pair is its 64-byte seed `d || z`, an
ML-DSA key pair its 32-byte seed `xi`. Every operation that needs the
expanded key derives it on the stack and wipes it before returning, so no
expanded private key outlives a call. The cost of that choice is measured in
[`psa-path-study.md`](psa-path-study.md).

`psa_driver_api/` and `low_level_driver/` include no Zephyr header. The host
build in `drivers/psa/tests/host` compiles them against a patched
TF-PSA-Crypto with `-Wall -Wextra -Werror`, which is how they would be built
in `tf-psa-crypto-drivers`. In Zephyr, `CONFIG_PQCP_PSA_DRIVER_MLKEM` and
`CONFIG_PQCP_PSA_DRIVER_MLDSA` build them and declare them to TF-PSA-Crypto
through `CONFIG_TF_PSA_CRYPTO_DRIVER_CONFIG_FILE`.

## Why a patch series

TF-PSA-Crypto 1.1.1 and 1.3.0 have no `psa_encapsulate`, no ML-KEM
identifiers, and ML-DSA only as an internal mldsa-native build with no PSA
entry point. The series adds the smallest set of changes that makes the
drivers reachable through the standard API; see
[`upstream-status.md`](upstream-status.md) for each patch.

# PSA identifiers for ML-KEM and ML-DSA

This module uses the identifiers of the PSA Certified Crypto API, not values of
its own. This page records each one, where it comes from, and what the module
used before. `scripts/check_psa_pqc_ids.py` enforces the table.

Sources:

- PSA Certified Crypto API 1.3 PQC Extension, Beta issue 3 (AES 0119,
  2025-09-23), sections 2.2 (ML-KEM) and 2.3 (ML-DSA). Beta: the extension
  warns that key formats may still change.
- PSA Certified Crypto API 1.4.1 (IHI 0086), section 10.12 (key
  encapsulation: `psa_encapsulate`, `psa_decapsulate`, size macros, usage
  flags).
- TF-PSA-Crypto 1.1.1 (Zephyr 4.5) and 1.3.0 define none of the ML-KEM
  identifiers and no key-encapsulation API. The patch series in
  `zephyr/patches/tf-psa-crypto` adds them.

## Identifiers

| Identifier | Specification | Before alignment | TF-PSA-Crypto 1.1.1 |
|---|---|---|---|
| `PSA_KEY_TYPE_ML_KEM_KEY_PAIR` | `0x7004` | `0x7002` | not defined (patch 0001) |
| `PSA_KEY_TYPE_ML_KEM_PUBLIC_KEY` | `0x4004` | `0x4002` | not defined (patch 0001) |
| `PSA_ALG_ML_KEM` | `0x0c000200` | `0x06000E00`/`01`/`02`, one per level | not defined (patch 0001) |
| KEM algorithm category | `0x0c` | none | not defined (patch 0001) |
| `PSA_KEY_TYPE_ML_DSA_KEY_PAIR` | `0x7002` | `0x7003` | `0x7002` is `PSA_KEY_TYPE_DSA_KEY_PAIR` |
| `PSA_KEY_TYPE_ML_DSA_PUBLIC_KEY` | `0x4002` | `0x4003` | `0x4002` is `PSA_KEY_TYPE_DSA_PUBLIC_KEY` |
| `PSA_ALG_ML_DSA` (hedged, pure) | `0x06004400` | `0x06000F00`/`01`/`02`, one per level | not defined |
| `PSA_ALG_DETERMINISTIC_ML_DSA` | `0x06004500` | none | not defined |
| `PSA_ALG_HASH_ML_DSA(h)` | `0x06004600 \| h` | none | not defined |
| `PSA_ALG_DETERMINISTIC_HASH_ML_DSA(h)` | `0x06004700 \| h` | none | not defined |

The parameter set is the key size, not the algorithm: ML-KEM uses `key_bits`
512, 768 or 1024, ML-DSA uses 128, 192 or 256 (44, 65, 87).

## What the old values got wrong

1. The old ML-KEM key types `0x7002`/`0x4002` are the specification's ML-DSA
   key types. A key created by the old ML-KEM driver would be read as an
   ML-DSA key by any conforming implementation.
2. The old ML-KEM algorithm ids sat in the signature category (`0x06`), so
   `PSA_ALG_IS_SIGN()` was true for them.
3. One algorithm id per parameter set does not match PSA, where one algorithm
   covers all sets and the key size selects the set.
4. The old ML-DSA bridge exposed "sign hash" as pure ML-DSA over the digest
   bytes. That is not HashML-DSA. The bridge now returns
   `PSA_ERROR_NOT_SUPPORTED` for `PSA_ALG_HASH_ML_DSA` instead of producing a
   signature no conforming verifier would accept.

## Key formats

| Key | PSA format | ML-KEM driver key slot | ML-DSA bridge key slot |
|---|---|---|---|
| ML-KEM key pair | 64-byte seed `d \|\| z` | the seed (same as export) | - |
| ML-KEM public key | encapsulation key `ek` | `ek` | - |
| ML-DSA key pair | 32-byte seed `xi` | - | `pk \|\| sk` (not yet the spec format) |
| ML-DSA public key | `pk` | - | `pk` |

The ML-KEM driver keeps only the seed in the key slot and expands it for each
operation, then wipes the expanded key. That keeps the slot small and the
long-lived secret at 64 bytes; the cost of re-expanding is measured in
`docs/psa-path-study.md`.

The ML-DSA bridge still imports and stores the expanded key pair. Moving it to
the seed format is left until TF-PSA-Crypto exposes ML-DSA to applications;
see `docs/upstream-status.md`.

## Upstream conflict found by the check

TF-PSA-Crypto 1.1.1 `include/psa/crypto_extra.h` defines the Mbed TLS vendor
key types `PSA_KEY_TYPE_DSA_KEY_PAIR = 0x7002` and
`PSA_KEY_TYPE_DSA_PUBLIC_KEY = 0x4002`, unused anywhere else in the library.
The PQC Extension assigns the same values to ML-DSA. TF-PSA-Crypto has to
retire or renumber the vendor DSA types before it can expose ML-DSA keys to
applications. The id check reports this as a documented upstream conflict
rather than a failure.

## Enforcement

`scripts/check_psa_pqc_ids.py` (host assurance step "PSA PQC identifiers"):

1. every value in `include/pqcp_zephyr/psa_pqc_ids.h` equals the table above;
2. no value collides with another identifier in the TF-PSA-Crypto headers,
   apart from the documented DSA conflict;
3. none of the retired provisional values appears in C sources.

`psa_pqc_ids.h` also carries `_Static_assert`s that the ML-KEM and ML-DSA key
types differ and that each key pair maps to its own public key type.

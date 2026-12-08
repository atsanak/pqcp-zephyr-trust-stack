/*
 * SPDX-License-Identifier: MIT
 *
 * PSA Crypto identifiers for ML-KEM and ML-DSA.
 *
 * Values follow the PSA Certified Crypto API 1.3 PQC Extension (Beta,
 * AES 0119 issue 3) and the key encapsulation chapter of the PSA Certified
 * Crypto API 1.4.1 (IHI 0086, section 10.12). See docs/psa-pqc-alignment.md.
 *
 * Every definition sits under #ifndef so that official TF-PSA-Crypto headers
 * win once they define the same names. scripts/check_psa_pqc_ids.py fails if
 * a value here differs from the specification table or collides with any
 * other identifier in the TF-PSA-Crypto headers.
 */

#ifndef PQCP_ZEPHYR_PSA_PQC_IDS_H
#define PQCP_ZEPHYR_PSA_PQC_IDS_H

#include <psa/crypto.h>

/* ---- Key encapsulation (Crypto API 1.4.1, 10.12) ---- */

#ifndef PSA_ALG_IS_KEY_ENCAPSULATION
#define PSA_ALG_IS_KEY_ENCAPSULATION(alg) \
    (((alg) & 0x7f000000) == 0x0c000000)
#endif

/* ---- ML-KEM (PQC Extension 2.2) ---- */

#ifndef PSA_KEY_TYPE_ML_KEM_KEY_PAIR
#define PSA_KEY_TYPE_ML_KEM_KEY_PAIR    ((psa_key_type_t)0x7004)
#endif
#ifndef PSA_KEY_TYPE_ML_KEM_PUBLIC_KEY
#define PSA_KEY_TYPE_ML_KEM_PUBLIC_KEY  ((psa_key_type_t)0x4004)
#endif
#ifndef PSA_KEY_TYPE_IS_ML_KEM
#define PSA_KEY_TYPE_IS_ML_KEM(type) \
    (PSA_KEY_TYPE_PUBLIC_KEY_OF_KEY_PAIR(type) == 0x4004)
#endif
#ifndef PSA_ALG_ML_KEM
#define PSA_ALG_ML_KEM                  ((psa_algorithm_t)0x0c000200)
#endif
#ifndef PSA_ALG_IS_ML_KEM
#define PSA_ALG_IS_ML_KEM(alg)          ((alg) == PSA_ALG_ML_KEM)
#endif

/* key_bits is the strength: 512, 768 or 1024. Key pair data is d || z. */
#define PQCP_PSA_ML_KEM_SEED_SIZE       64u
#define PQCP_PSA_ML_KEM_SS_SIZE         32u
#define PQCP_PSA_ML_KEM_PK_SIZE(bits) \
    ((bits) == 512u ? 800u : (bits) == 768u ? 1184u : (bits) == 1024u ? 1568u : 0u)
#define PQCP_PSA_ML_KEM_CT_SIZE(bits) \
    ((bits) == 512u ? 768u : (bits) == 768u ? 1088u : (bits) == 1024u ? 1568u : 0u)

/* ---- ML-DSA (PQC Extension 2.3) ---- */

#ifndef PSA_KEY_TYPE_ML_DSA_KEY_PAIR
#define PSA_KEY_TYPE_ML_DSA_KEY_PAIR    ((psa_key_type_t)0x7002)
#endif
#ifndef PSA_KEY_TYPE_ML_DSA_PUBLIC_KEY
#define PSA_KEY_TYPE_ML_DSA_PUBLIC_KEY  ((psa_key_type_t)0x4002)
#endif
#ifndef PSA_KEY_TYPE_IS_ML_DSA
#define PSA_KEY_TYPE_IS_ML_DSA(type) \
    (PSA_KEY_TYPE_PUBLIC_KEY_OF_KEY_PAIR(type) == 0x4002)
#endif
#ifndef PSA_ALG_ML_DSA
#define PSA_ALG_ML_DSA                  ((psa_algorithm_t)0x06004400)
#endif
#ifndef PSA_ALG_DETERMINISTIC_ML_DSA
#define PSA_ALG_DETERMINISTIC_ML_DSA    ((psa_algorithm_t)0x06004500)
#endif
#ifndef PSA_ALG_HASH_ML_DSA
#define PSA_ALG_HASH_ML_DSA(hash_alg) \
    ((psa_algorithm_t)(0x06004600 | ((hash_alg) & 0x000000ff)))
#endif
#ifndef PSA_ALG_DETERMINISTIC_HASH_ML_DSA
#define PSA_ALG_DETERMINISTIC_HASH_ML_DSA(hash_alg) \
    ((psa_algorithm_t)(0x06004700 | ((hash_alg) & 0x000000ff)))
#endif
#ifndef PSA_ALG_IS_ML_DSA
#define PSA_ALG_IS_ML_DSA(alg)          (((alg) & ~0x00000100) == 0x06004400)
#endif
#ifndef PSA_ALG_IS_HASH_ML_DSA
#define PSA_ALG_IS_HASH_ML_DSA(alg)     (((alg) & ~0x000001ff) == 0x06004600)
#endif

/* key_bits is the strength: 128 (ML-DSA-44), 192 (65) or 256 (87). Key pair
 * data is the 32-byte seed xi. */
#define PQCP_PSA_ML_DSA_SEED_SIZE       32u

/* Compile-time guard: the four key types must stay distinct. */
_Static_assert(PSA_KEY_TYPE_ML_KEM_KEY_PAIR != PSA_KEY_TYPE_ML_DSA_KEY_PAIR,
               "ML-KEM and ML-DSA key pair types collide");
_Static_assert(PSA_KEY_TYPE_ML_KEM_PUBLIC_KEY != PSA_KEY_TYPE_ML_DSA_PUBLIC_KEY,
               "ML-KEM and ML-DSA public key types collide");
_Static_assert(PSA_KEY_TYPE_PUBLIC_KEY_OF_KEY_PAIR(PSA_KEY_TYPE_ML_KEM_KEY_PAIR) ==
               PSA_KEY_TYPE_ML_KEM_PUBLIC_KEY, "ML-KEM key pair/public mismatch");
_Static_assert(PSA_KEY_TYPE_PUBLIC_KEY_OF_KEY_PAIR(PSA_KEY_TYPE_ML_DSA_KEY_PAIR) ==
               PSA_KEY_TYPE_ML_DSA_PUBLIC_KEY, "ML-DSA key pair/public mismatch");
_Static_assert(PSA_ALG_IS_KEY_ENCAPSULATION(PSA_ALG_ML_KEM), "ML-KEM is not a KEM id");
_Static_assert(PSA_ALG_IS_SIGN(PSA_ALG_ML_DSA), "ML-DSA is not a signature id");

#endif /* PQCP_ZEPHYR_PSA_PQC_IDS_H */

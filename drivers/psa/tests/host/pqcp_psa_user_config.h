/* SPDX-License-Identifier: MIT
 * TF-PSA-Crypto user configuration for the host build of the PQCP PSA
 * drivers. Needs the patches in zephyr/patches/tf-psa-crypto. */
#define PSA_WANT_ALG_ML_KEM 1
#define MBEDTLS_PSA_ACCEL_ALG_ML_KEM
#define PSA_CRYPTO_DRIVER_PQCP_MLKEM

#define PSA_WANT_ALG_ML_DSA 1
#define MBEDTLS_PSA_ACCEL_ALG_ML_DSA
#define PSA_CRYPTO_DRIVER_PQCP_MLDSA

/* TF-PSA-Crypto's own mldsa-native build, for the differential test. */
#define TF_PSA_CRYPTO_PQCP_MLDSA_ENABLED
#define TF_PSA_CRYPTO_PQCP_MLDSA_87_ENABLED

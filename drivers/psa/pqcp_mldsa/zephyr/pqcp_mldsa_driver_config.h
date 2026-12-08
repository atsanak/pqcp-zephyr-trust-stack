/* SPDX-License-Identifier: MIT
 * TF-PSA-Crypto driver configuration for the PQCP ML-DSA driver (needs the
 * patch series in zephyr/patches: west patch apply). */
#define PSA_WANT_ALG_ML_DSA 1
#define MBEDTLS_PSA_ACCEL_ALG_ML_DSA
#define PSA_CRYPTO_DRIVER_PQCP_MLDSA

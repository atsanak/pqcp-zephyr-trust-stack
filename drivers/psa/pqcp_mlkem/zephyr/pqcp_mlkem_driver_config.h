/* SPDX-License-Identifier: MIT
 *
 * TF-PSA-Crypto driver configuration for the PQCP ML-KEM driver, included
 * at the end of Zephyr's config-tf-psa-crypto.h through
 * CONFIG_TF_PSA_CRYPTO_DRIVER_CONFIG_FILE. Needs the TF-PSA-Crypto patch
 * series in zephyr/patches (west patch apply). */
#define PSA_WANT_ALG_ML_KEM 1
#define MBEDTLS_PSA_ACCEL_ALG_ML_KEM
#define PSA_CRYPTO_DRIVER_PQCP_MLKEM

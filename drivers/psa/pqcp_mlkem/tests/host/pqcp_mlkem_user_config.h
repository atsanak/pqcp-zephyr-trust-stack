/* SPDX-License-Identifier: MIT
 * TF-PSA-Crypto user configuration for the host build of the PQCP ML-KEM
 * driver. Needs the patches in patches/tf-psa-crypto. */
#define PSA_WANT_ALG_ML_KEM 1
#define MBEDTLS_PSA_ACCEL_ALG_ML_KEM
#define PSA_CRYPTO_DRIVER_PQCP_MLKEM

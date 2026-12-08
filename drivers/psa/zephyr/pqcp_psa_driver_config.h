/* SPDX-License-Identifier: MIT
 *
 * Included at the end of Zephyr's config-tf-psa-crypto.h through
 * CONFIG_TF_PSA_CRYPTO_DRIVER_CONFIG_FILE: declares which PQCP PSA drivers
 * this image carries. */
#if defined(CONFIG_PQCP_PSA_DRIVER_MLKEM)
#include "pqcp_mlkem_driver_config.h"
#endif
#if defined(CONFIG_PQCP_PSA_DRIVER_MLDSA)
#include "pqcp_mldsa_driver_config.h"
#endif

/*
 * SPDX-License-Identifier: MIT
 *
 * Declarations of the mlkem-native functions used by the PQCP ML-KEM PSA
 * driver, one parameter set at a time (same pattern as TF-PSA-Crypto's
 * drivers/pqcp/src/wrap_mldsa_native.h).
 */

#ifndef PQCP_MLKEM_NATIVE_H
#define PQCP_MLKEM_NATIVE_H

/* An integrator may build its own single-level mlkem-native with a global
 * MLK_CONFIG_PARAMETER_SET (the Zephyr module does). It must not leak into
 * this multi-level build. */
#undef MLK_CONFIG_PARAMETER_SET
#undef MLKEM_K
#undef MLK_CONFIG_FILE
#define MLK_CONFIG_FILE "pqcp_mlkem_native_config.h"

#define MLK_CONFIG_PARAMETER_SET 512
#include "mlkem_native.h"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_H

#define MLK_CONFIG_PARAMETER_SET 768
#include "mlkem_native.h"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_H

#define MLK_CONFIG_PARAMETER_SET 1024
#include "mlkem_native.h"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_H

#endif /* PQCP_MLKEM_NATIVE_H */

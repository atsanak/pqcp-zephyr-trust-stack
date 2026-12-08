/*
 * SPDX-License-Identifier: MIT
 *
 * Declarations of the mldsa-native functions used by the PQCP ML-DSA PSA
 * driver, one parameter set at a time.
 */

#ifndef PQCP_MLDSA_NATIVE_H
#define PQCP_MLDSA_NATIVE_H

/* Keep an integrator's global single-level settings out of this build. */
#undef MLD_CONFIG_PARAMETER_SET
#undef MLDSA_MODE
#undef MLD_CONFIG_FILE
#define MLD_CONFIG_FILE "pqcp_mldsa_native_config.h"

#define MLD_CONFIG_PARAMETER_SET 44
#include "mldsa_native.h"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_H

#define MLD_CONFIG_PARAMETER_SET 65
#include "mldsa_native.h"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_H

#define MLD_CONFIG_PARAMETER_SET 87
#include "mldsa_native.h"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_H

#endif /* PQCP_MLDSA_NATIVE_H */

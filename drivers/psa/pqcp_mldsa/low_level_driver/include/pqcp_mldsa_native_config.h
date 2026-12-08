/*
 * SPDX-License-Identifier: MIT
 *
 * mldsa-native configuration for the PQCP ML-DSA PSA driver. All three
 * parameter sets are built into one translation unit; public functions are
 * named pqcp_psa_mldsa<44|65|87>_<keypair_internal|signature_internal|...>.
 * Randomness is supplied by the PSA driver.
 */

#ifndef PQCP_MLDSA_NATIVE_CONFIG_H
#define PQCP_MLDSA_NATIVE_CONFIG_H

#define MLD_CONFIG_NAMESPACE_PREFIX pqcp_psa_mldsa
#define MLD_CONFIG_MULTILEVEL_BUILD
#define MLD_CONFIG_NO_RANDOMIZED_API
#define MLD_CONFIG_NO_SUPERCOP
#define MLD_CONFIG_INTERNAL_API_QUALIFIER static

#endif /* PQCP_MLDSA_NATIVE_CONFIG_H */

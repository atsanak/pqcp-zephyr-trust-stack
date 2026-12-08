/*
 * SPDX-License-Identifier: MIT
 *
 * mlkem-native configuration for the PQCP ML-KEM PSA driver.
 *
 * All three parameter sets are built into one translation unit
 * (low_level_driver/src/pqcp_mlkem_native.c). Public functions are named
 * pqcp_psa_mlkem<512|768|1024>_<keypair_derand|enc_derand|dec|check_pk>.
 * Randomness is always supplied by the PSA driver, so the randomized
 * mlkem-native API is compiled out.
 */

#ifndef PQCP_MLKEM_NATIVE_CONFIG_H
#define PQCP_MLKEM_NATIVE_CONFIG_H

#define MLK_CONFIG_NAMESPACE_PREFIX pqcp_psa_mlkem
#define MLK_CONFIG_MULTILEVEL_BUILD
#define MLK_CONFIG_NO_RANDOMIZED_API
#define MLK_CONFIG_NO_SUPERCOP
#define MLK_CONFIG_INTERNAL_API_QUALIFIER static

#endif /* PQCP_MLKEM_NATIVE_CONFIG_H */

/*
 * SPDX-License-Identifier: MIT
 *
 * Monolithic build of mlkem-native for the PQCP ML-KEM PSA driver.
 * Only this file and the headers under include/ are ours; the mlkem-native
 * sources are pulled in through #include, as TF-PSA-Crypto does for
 * mldsa-native in drivers/pqcp/src/wrap_mldsa_native.c.
 */

#include "pqcp_mlkem_native.h"

#define MLK_CONFIG_MULTILEVEL_WITH_SHARED
#define MLK_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS

#define MLK_CONFIG_PARAMETER_SET 512
#include "mlkem_native.c"
#undef MLK_CONFIG_PARAMETER_SET

#undef MLK_CONFIG_MULTILEVEL_WITH_SHARED
#define MLK_CONFIG_MULTILEVEL_NO_SHARED

#define MLK_CONFIG_PARAMETER_SET 768
#include "mlkem_native.c"
#undef MLK_CONFIG_PARAMETER_SET

#undef MLK_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS

#define MLK_CONFIG_PARAMETER_SET 1024
#include "mlkem_native.c"
#undef MLK_CONFIG_PARAMETER_SET

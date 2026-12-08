/*
 * SPDX-License-Identifier: MIT
 *
 * PQCP ML-KEM transparent PSA crypto driver (FIPS 203).
 *
 * Entry points follow the PSA Crypto driver interface for a transparent
 * driver with prefix "pqcp_mlkem_psa". Identifiers follow the PSA Certified
 * Crypto API 1.3 PQC Extension: key types PSA_KEY_TYPE_ML_KEM_KEY_PAIR /
 * PSA_KEY_TYPE_ML_KEM_PUBLIC_KEY, algorithm PSA_ALG_ML_KEM, key_bits
 * 512/768/1024.
 *
 * Key buffer formats (equal to the PSA import/export formats):
 *   key pair:   the 64-byte seed d || z. The expanded keys are recomputed
 *               per operation and wiped before return, so no expanded
 *               decapsulation key is ever kept in a key slot.
 *   public key: the encapsulation key ek (800/1184/1568 bytes).
 *
 * This header and its source depend only on the PSA Crypto headers and on
 * mlkem-native; they include no Zephyr header.
 */

#ifndef PQCP_MLKEM_PSA_DRIVER_H
#define PQCP_MLKEM_PSA_DRIVER_H

#include <stddef.h>
#include <stdint.h>
#include <psa/crypto.h>

#ifdef __cplusplus
extern "C" {
#endif

psa_status_t pqcp_mlkem_psa_generate_key(const psa_key_attributes_t *attributes,
                                     uint8_t *key_buffer, size_t key_buffer_size,
                                     size_t *key_buffer_length);

psa_status_t pqcp_mlkem_psa_import_key(const psa_key_attributes_t *attributes,
                                   const uint8_t *data, size_t data_length,
                                   uint8_t *key_buffer, size_t key_buffer_size,
                                   size_t *key_buffer_length, size_t *bits);

psa_status_t pqcp_mlkem_psa_export_key(const psa_key_attributes_t *attributes,
                                   const uint8_t *key_buffer, size_t key_buffer_size,
                                   uint8_t *data, size_t data_size,
                                   size_t *data_length);

psa_status_t pqcp_mlkem_psa_export_public_key(const psa_key_attributes_t *attributes,
                                          const uint8_t *key_buffer,
                                          size_t key_buffer_size,
                                          uint8_t *data, size_t data_size,
                                          size_t *data_length);

/* Key encapsulation (Crypto API 1.4.1 section 10.12). The shared secret is
 * returned to the core, which imports it as the output key. */
psa_status_t pqcp_mlkem_psa_encapsulate(const psa_key_attributes_t *attributes,
                                    const uint8_t *key_buffer, size_t key_buffer_size,
                                    psa_algorithm_t alg,
                                    uint8_t *ciphertext, size_t ciphertext_size,
                                    size_t *ciphertext_length,
                                    uint8_t *shared_secret, size_t shared_secret_size,
                                    size_t *shared_secret_length);

psa_status_t pqcp_mlkem_psa_decapsulate(const psa_key_attributes_t *attributes,
                                    const uint8_t *key_buffer, size_t key_buffer_size,
                                    psa_algorithm_t alg,
                                    const uint8_t *ciphertext, size_t ciphertext_length,
                                    uint8_t *shared_secret, size_t shared_secret_size,
                                    size_t *shared_secret_length);

#if defined(PQCP_MLKEM_PSA_TEST_HOOKS)
/* TEST ONLY. The next random draw of the driver (32 bytes for m, 64 bytes for
 * d || z) is taken from these bytes instead of psa_generate_random(). Used to
 * replay ACVP encapsulation vectors through the PSA API. Release images must
 * not define PQCP_MLKEM_PSA_TEST_HOOKS; scripts/check_psa_test_hooks.py fails
 * the build if they do. */
void pqcp_mlkem_psa_test_set_coins(const uint8_t *coins, size_t length);
#endif

#ifdef __cplusplus
}
#endif

#endif /* PQCP_MLKEM_PSA_DRIVER_H */

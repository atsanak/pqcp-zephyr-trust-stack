/*
 * SPDX-License-Identifier: MIT
 *
 * PQCP ML-DSA transparent PSA crypto driver (FIPS 204), driver prefix
 * "pqcp_mldsa_psa".
 *
 * Identifiers follow the PSA Certified Crypto API 1.3 PQC Extension:
 * PSA_KEY_TYPE_ML_DSA_KEY_PAIR / _PUBLIC_KEY with key_bits 128/192/256 for
 * ML-DSA-44/65/87; PSA_ALG_ML_DSA (hedged), PSA_ALG_DETERMINISTIC_ML_DSA,
 * PSA_ALG_HASH_ML_DSA(h) and PSA_ALG_DETERMINISTIC_HASH_ML_DSA(h). Contexts
 * are empty, as the extension requires.
 *
 * Key buffer formats equal the PSA import/export formats: the 32-byte seed
 * xi for a key pair (expanded per operation, then wiped), pk for a public
 * key.
 *
 * TF-PSA-Crypto is integrating ML-DSA itself (mldsa-native, ML-DSA-87). This
 * driver bridges Zephyr applications until that is exposed through the PSA
 * API, and serves as an independent build to cross-check it against.
 */

#ifndef PQCP_MLDSA_PSA_DRIVER_H
#define PQCP_MLDSA_PSA_DRIVER_H

#include <stddef.h>
#include <stdint.h>
#include <psa/crypto.h>

#ifdef __cplusplus
extern "C" {
#endif

psa_status_t pqcp_mldsa_psa_generate_key(const psa_key_attributes_t *attributes,
                                         uint8_t *key_buffer, size_t key_buffer_size,
                                         size_t *key_buffer_length);

psa_status_t pqcp_mldsa_psa_import_key(const psa_key_attributes_t *attributes,
                                       const uint8_t *data, size_t data_length,
                                       uint8_t *key_buffer, size_t key_buffer_size,
                                       size_t *key_buffer_length, size_t *bits);

psa_status_t pqcp_mldsa_psa_export_key(const psa_key_attributes_t *attributes,
                                       const uint8_t *key_buffer, size_t key_buffer_size,
                                       uint8_t *data, size_t data_size,
                                       size_t *data_length);

psa_status_t pqcp_mldsa_psa_export_public_key(const psa_key_attributes_t *attributes,
                                              const uint8_t *key_buffer,
                                              size_t key_buffer_size,
                                              uint8_t *data, size_t data_size,
                                              size_t *data_length);

psa_status_t pqcp_mldsa_psa_sign_message(const psa_key_attributes_t *attributes,
                                         const uint8_t *key_buffer, size_t key_buffer_size,
                                         psa_algorithm_t alg,
                                         const uint8_t *input, size_t input_length,
                                         uint8_t *signature, size_t signature_size,
                                         size_t *signature_length);

psa_status_t pqcp_mldsa_psa_verify_message(const psa_key_attributes_t *attributes,
                                           const uint8_t *key_buffer, size_t key_buffer_size,
                                           psa_algorithm_t alg,
                                           const uint8_t *input, size_t input_length,
                                           const uint8_t *signature, size_t signature_length);

psa_status_t pqcp_mldsa_psa_sign_hash(const psa_key_attributes_t *attributes,
                                      const uint8_t *key_buffer, size_t key_buffer_size,
                                      psa_algorithm_t alg,
                                      const uint8_t *hash, size_t hash_length,
                                      uint8_t *signature, size_t signature_size,
                                      size_t *signature_length);

psa_status_t pqcp_mldsa_psa_verify_hash(const psa_key_attributes_t *attributes,
                                        const uint8_t *key_buffer, size_t key_buffer_size,
                                        psa_algorithm_t alg,
                                        const uint8_t *hash, size_t hash_length,
                                        const uint8_t *signature, size_t signature_length);

#ifdef __cplusplus
}
#endif

#endif /* PQCP_MLDSA_PSA_DRIVER_H */

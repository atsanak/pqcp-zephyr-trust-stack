/*
 * SPDX-License-Identifier: MIT
 *
 * PQCP ML-DSA transparent PSA crypto driver (FIPS 204), backed by
 * mldsa-native. See pqcp_mldsa_psa_driver.h.
 */

#include <stdbool.h>
#include <string.h>

#include <psa/crypto.h>
#include <mbedtls/platform_util.h>

#include "pqcp_mldsa_psa_driver.h"
#include "pqcp_mldsa_native.h"

#if !defined(PSA_ALG_ML_DSA)
#include <pqcp_zephyr/psa_pqc_ids.h>
#endif

#define MLDSA_SEED_SIZE 32u
#define MLDSA_RND_SIZE  32u
#define MLDSA_PK_MAX    2592u
#define MLDSA_SK_MAX    4896u

typedef struct {
    size_t bits;
    size_t pk_size;
    size_t sk_size;
    size_t sig_size;
    int (*keypair)(uint8_t *pk, uint8_t *sk, const uint8_t *seed);
    int (*sign)(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen,
                const uint8_t *pre, size_t prelen, const uint8_t *rnd,
                const uint8_t *sk, int externalmu);
    int (*verify)(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen,
                  const uint8_t *ctx, size_t ctxlen, const uint8_t *pk);
    int (*sign_ph)(uint8_t *sig, size_t *siglen, const uint8_t *ph, size_t phlen,
                   const uint8_t *ctx, size_t ctxlen, const uint8_t *rnd,
                   const uint8_t *sk, int hashalg);
    int (*verify_ph)(const uint8_t *sig, size_t siglen, const uint8_t *ph,
                     size_t phlen, const uint8_t *ctx, size_t ctxlen,
                     const uint8_t *pk, int hashalg);
} mldsa_params_t;

#define MLDSA_ADAPT(L)                                                            \
    static int kp_##L(uint8_t *pk, uint8_t *sk, const uint8_t *seed)             \
    { return pqcp_psa_mldsa##L##_keypair_internal(pk, sk, seed); }                \
    static int sg_##L(uint8_t *sig, size_t *siglen, const uint8_t *m,             \
                      size_t mlen, const uint8_t *pre, size_t prelen,             \
                      const uint8_t *rnd, const uint8_t *sk, int emu)             \
    { return pqcp_psa_mldsa##L##_signature_internal(sig, siglen, m, mlen, pre,    \
                                                    prelen, rnd, sk, emu); }      \
    static int vf_##L(const uint8_t *sig, size_t siglen, const uint8_t *m,        \
                      size_t mlen, const uint8_t *ctx, size_t ctxlen,             \
                      const uint8_t *pk)                                          \
    { return pqcp_psa_mldsa##L##_verify(sig, siglen, m, mlen, ctx, ctxlen, pk); } \
    static int sph_##L(uint8_t *sig, size_t *siglen, const uint8_t *ph,           \
                       size_t phlen, const uint8_t *ctx, size_t ctxlen,           \
                       const uint8_t *rnd, const uint8_t *sk, int h)              \
    { return pqcp_psa_mldsa##L##_signature_pre_hash_internal(                     \
          sig, siglen, ph, phlen, ctx, ctxlen, rnd, sk, h); }                     \
    static int vph_##L(const uint8_t *sig, size_t siglen, const uint8_t *ph,      \
                       size_t phlen, const uint8_t *ctx, size_t ctxlen,           \
                       const uint8_t *pk, int h)                                  \
    { return pqcp_psa_mldsa##L##_verify_pre_hash_internal(                        \
          sig, siglen, ph, phlen, ctx, ctxlen, pk, h); }

MLDSA_ADAPT(44)
MLDSA_ADAPT(65)
MLDSA_ADAPT(87)

static const mldsa_params_t mldsa_params[] = {
    { 128, 1312, 2560, 2420, kp_44, sg_44, vf_44, sph_44, vph_44 },
    { 192, 1952, 4032, 3309, kp_65, sg_65, vf_65, sph_65, vph_65 },
    { 256, 2592, 4896, 4627, kp_87, sg_87, vf_87, sph_87, vph_87 },
};

static const mldsa_params_t *mldsa_params_for(size_t bits, psa_key_type_t type,
                                              size_t import_length)
{
    for (size_t i = 0; i < sizeof(mldsa_params) / sizeof(mldsa_params[0]); i++) {
        const mldsa_params_t *p = &mldsa_params[i];
        if ((bits != 0u) ? (p->bits == bits) :
            (type == PSA_KEY_TYPE_ML_DSA_PUBLIC_KEY && p->pk_size == import_length)) {
            return p;
        }
    }
    return NULL;
}

static psa_status_t mldsa_check(const psa_key_attributes_t *attributes,
                                const mldsa_params_t **p)
{
    psa_key_type_t type = psa_get_key_type(attributes);

    if (!PSA_KEY_TYPE_IS_ML_DSA(type)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    *p = mldsa_params_for(psa_get_key_bits(attributes), type, 0);
    return (*p == NULL) ? PSA_ERROR_NOT_SUPPORTED : PSA_SUCCESS;
}

/* FIPS 204 HashML-DSA pre-hash identifiers used by mldsa-native. */
static int mldsa_prehash_id(psa_algorithm_t hash_alg, size_t *digest_len)
{
    switch (hash_alg) {
    case PSA_ALG_SHA_224:     *digest_len = 28; return MLD_PREHASH_SHA2_224;
    case PSA_ALG_SHA_256:     *digest_len = 32; return MLD_PREHASH_SHA2_256;
    case PSA_ALG_SHA_384:     *digest_len = 48; return MLD_PREHASH_SHA2_384;
    case PSA_ALG_SHA_512:     *digest_len = 64; return MLD_PREHASH_SHA2_512;
    case PSA_ALG_SHA3_224:    *digest_len = 28; return MLD_PREHASH_SHA3_224;
    case PSA_ALG_SHA3_256:    *digest_len = 32; return MLD_PREHASH_SHA3_256;
    case PSA_ALG_SHA3_384:    *digest_len = 48; return MLD_PREHASH_SHA3_384;
    case PSA_ALG_SHA3_512:    *digest_len = 64; return MLD_PREHASH_SHA3_512;
    default:                  return -1;
    }
}

static bool mldsa_alg_is_pure(psa_algorithm_t alg)
{
    return (alg == PSA_ALG_ML_DSA) || (alg == PSA_ALG_DETERMINISTIC_ML_DSA);
}

static bool mldsa_alg_is_deterministic(psa_algorithm_t alg)
{
    return (alg == PSA_ALG_DETERMINISTIC_ML_DSA) ||
           ((alg & ~0x000000ffu) == 0x06004700u);
}

static psa_status_t mldsa_rnd(psa_algorithm_t alg, uint8_t rnd[MLDSA_RND_SIZE])
{
    if (mldsa_alg_is_deterministic(alg)) {
        memset(rnd, 0, MLDSA_RND_SIZE);
        return PSA_SUCCESS;
    }
    return psa_generate_random(rnd, MLDSA_RND_SIZE);
}

/* Get the public key from a key buffer (copy or expand). */
static psa_status_t mldsa_public(const psa_key_attributes_t *attributes,
                                 const mldsa_params_t *p, const uint8_t *key_buffer,
                                 size_t key_buffer_size, uint8_t *pk)
{
    uint8_t sk[MLDSA_SK_MAX];
    int ret;

    if (psa_get_key_type(attributes) == PSA_KEY_TYPE_ML_DSA_PUBLIC_KEY) {
        if (key_buffer_size != p->pk_size) {
            return PSA_ERROR_CORRUPTION_DETECTED;
        }
        memcpy(pk, key_buffer, p->pk_size);
        return PSA_SUCCESS;
    }
    if (key_buffer_size != MLDSA_SEED_SIZE) {
        return PSA_ERROR_CORRUPTION_DETECTED;
    }
    ret = p->keypair(pk, sk, key_buffer);
    mbedtls_platform_zeroize(sk, sizeof(sk));
    return (ret == 0) ? PSA_SUCCESS : PSA_ERROR_CORRUPTION_DETECTED;
}

psa_status_t pqcp_mldsa_psa_generate_key(const psa_key_attributes_t *attributes,
                                         uint8_t *key_buffer, size_t key_buffer_size,
                                         size_t *key_buffer_length)
{
    const mldsa_params_t *p;
    psa_status_t status = mldsa_check(attributes, &p);

    if (status != PSA_SUCCESS) {
        return status;
    }
    if (psa_get_key_type(attributes) != PSA_KEY_TYPE_ML_DSA_KEY_PAIR) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if (key_buffer_size < MLDSA_SEED_SIZE) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }
    status = psa_generate_random(key_buffer, MLDSA_SEED_SIZE);
    if (status != PSA_SUCCESS) {
        mbedtls_platform_zeroize(key_buffer, MLDSA_SEED_SIZE);
        return status;
    }
    *key_buffer_length = MLDSA_SEED_SIZE;
    return PSA_SUCCESS;
}

psa_status_t pqcp_mldsa_psa_import_key(const psa_key_attributes_t *attributes,
                                       const uint8_t *data, size_t data_length,
                                       uint8_t *key_buffer, size_t key_buffer_size,
                                       size_t *key_buffer_length, size_t *bits)
{
    psa_key_type_t type = psa_get_key_type(attributes);
    const mldsa_params_t *p;
    size_t want;

    if (!PSA_KEY_TYPE_IS_ML_DSA(type)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    p = mldsa_params_for(psa_get_key_bits(attributes), type, data_length);
    if (p == NULL) {
        return (psa_get_key_bits(attributes) == 0u) ?
               PSA_ERROR_INVALID_ARGUMENT : PSA_ERROR_NOT_SUPPORTED;
    }
    want = (type == PSA_KEY_TYPE_ML_DSA_KEY_PAIR) ? MLDSA_SEED_SIZE : p->pk_size;
    if (data_length != want) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (key_buffer_size < want) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }
    memcpy(key_buffer, data, want);
    *key_buffer_length = want;
    *bits = p->bits;
    return PSA_SUCCESS;
}

psa_status_t pqcp_mldsa_psa_export_key(const psa_key_attributes_t *attributes,
                                       const uint8_t *key_buffer, size_t key_buffer_size,
                                       uint8_t *data, size_t data_size,
                                       size_t *data_length)
{
    const mldsa_params_t *p;
    psa_status_t status = mldsa_check(attributes, &p);

    if (status != PSA_SUCCESS) {
        return status;
    }
    if (data_size < key_buffer_size) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }
    memcpy(data, key_buffer, key_buffer_size);
    *data_length = key_buffer_size;
    return PSA_SUCCESS;
}

psa_status_t pqcp_mldsa_psa_export_public_key(const psa_key_attributes_t *attributes,
                                              const uint8_t *key_buffer,
                                              size_t key_buffer_size,
                                              uint8_t *data, size_t data_size,
                                              size_t *data_length)
{
    const mldsa_params_t *p;
    psa_status_t status = mldsa_check(attributes, &p);

    if (status != PSA_SUCCESS) {
        return status;
    }
    if (data_size < p->pk_size) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }
    status = mldsa_public(attributes, p, key_buffer, key_buffer_size, data);
    if (status == PSA_SUCCESS) {
        *data_length = p->pk_size;
    }
    return status;
}

/* Sign with the expanded key: pure (ph == 0) or HashML-DSA (ph = id). */
static psa_status_t mldsa_sign(const psa_key_attributes_t *attributes,
                               const uint8_t *key_buffer, size_t key_buffer_size,
                               psa_algorithm_t alg, int prehash,
                               const uint8_t *input, size_t input_length,
                               uint8_t *signature, size_t signature_size,
                               size_t *signature_length)
{
    static const uint8_t pure_prefix[2] = { 0x00, 0x00 }; /* domain 0, empty ctx */
    const mldsa_params_t *p;
    psa_status_t status = mldsa_check(attributes, &p);
    uint8_t pk[MLDSA_PK_MAX];
    uint8_t sk[MLDSA_SK_MAX];
    uint8_t rnd[MLDSA_RND_SIZE];
    size_t siglen = 0;
    int ret;

    if (status != PSA_SUCCESS) {
        return status;
    }
    if (psa_get_key_type(attributes) != PSA_KEY_TYPE_ML_DSA_KEY_PAIR) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (key_buffer_size != MLDSA_SEED_SIZE) {
        return PSA_ERROR_CORRUPTION_DETECTED;
    }
    if (signature_size < p->sig_size) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }
    status = mldsa_rnd(alg, rnd);
    if (status != PSA_SUCCESS) {
        return status;
    }
    ret = p->keypair(pk, sk, key_buffer);
    if (ret == 0) {
        ret = (prehash == 0) ?
              p->sign(signature, &siglen, input, input_length, pure_prefix,
                      sizeof(pure_prefix), rnd, sk, 0) :
              p->sign_ph(signature, &siglen, input, input_length, NULL, 0, rnd,
                         sk, prehash);
    }
    mbedtls_platform_zeroize(sk, sizeof(sk));
    mbedtls_platform_zeroize(rnd, sizeof(rnd));
    if ((ret != 0) || (siglen != p->sig_size)) {
        mbedtls_platform_zeroize(signature, signature_size);
        return PSA_ERROR_CORRUPTION_DETECTED;
    }
    *signature_length = siglen;
    return PSA_SUCCESS;
}

static psa_status_t mldsa_verify(const psa_key_attributes_t *attributes,
                                 const uint8_t *key_buffer, size_t key_buffer_size,
                                 int prehash, const uint8_t *input, size_t input_length,
                                 const uint8_t *signature, size_t signature_length)
{
    const mldsa_params_t *p;
    psa_status_t status = mldsa_check(attributes, &p);
    uint8_t pk[MLDSA_PK_MAX];
    int ret;

    if (status != PSA_SUCCESS) {
        return status;
    }
    if (signature_length != p->sig_size) {
        return PSA_ERROR_INVALID_SIGNATURE;
    }
    status = mldsa_public(attributes, p, key_buffer, key_buffer_size, pk);
    if (status != PSA_SUCCESS) {
        return status;
    }
    ret = (prehash == 0) ?
          p->verify(signature, signature_length, input, input_length, NULL, 0, pk) :
          p->verify_ph(signature, signature_length, input, input_length, NULL, 0,
                       pk, prehash);
    return (ret == 0) ? PSA_SUCCESS : PSA_ERROR_INVALID_SIGNATURE;
}

psa_status_t pqcp_mldsa_psa_sign_message(const psa_key_attributes_t *attributes,
                                         const uint8_t *key_buffer, size_t key_buffer_size,
                                         psa_algorithm_t alg,
                                         const uint8_t *input, size_t input_length,
                                         uint8_t *signature, size_t signature_size,
                                         size_t *signature_length)
{
    /* HashML-DSA messages are hashed by the core, then signed via sign_hash. */
    if (!mldsa_alg_is_pure(alg)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    return mldsa_sign(attributes, key_buffer, key_buffer_size, alg, 0, input,
                      input_length, signature, signature_size, signature_length);
}

psa_status_t pqcp_mldsa_psa_verify_message(const psa_key_attributes_t *attributes,
                                           const uint8_t *key_buffer, size_t key_buffer_size,
                                           psa_algorithm_t alg,
                                           const uint8_t *input, size_t input_length,
                                           const uint8_t *signature, size_t signature_length)
{
    if (!mldsa_alg_is_pure(alg)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    return mldsa_verify(attributes, key_buffer, key_buffer_size, 0, input,
                        input_length, signature, signature_length);
}

psa_status_t pqcp_mldsa_psa_sign_hash(const psa_key_attributes_t *attributes,
                                      const uint8_t *key_buffer, size_t key_buffer_size,
                                      psa_algorithm_t alg,
                                      const uint8_t *hash, size_t hash_length,
                                      uint8_t *signature, size_t signature_size,
                                      size_t *signature_length)
{
    size_t digest_len = 0;
    int prehash;

    if (!PSA_ALG_IS_HASH_ML_DSA(alg)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    prehash = mldsa_prehash_id(PSA_ALG_SIGN_GET_HASH(alg), &digest_len);
    if (prehash < 0) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if (hash_length != digest_len) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    return mldsa_sign(attributes, key_buffer, key_buffer_size, alg, prehash, hash,
                      hash_length, signature, signature_size, signature_length);
}

psa_status_t pqcp_mldsa_psa_verify_hash(const psa_key_attributes_t *attributes,
                                        const uint8_t *key_buffer, size_t key_buffer_size,
                                        psa_algorithm_t alg,
                                        const uint8_t *hash, size_t hash_length,
                                        const uint8_t *signature, size_t signature_length)
{
    size_t digest_len = 0;
    int prehash;

    if (!PSA_ALG_IS_HASH_ML_DSA(alg)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    prehash = mldsa_prehash_id(PSA_ALG_SIGN_GET_HASH(alg), &digest_len);
    if (prehash < 0) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if (hash_length != digest_len) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    return mldsa_verify(attributes, key_buffer, key_buffer_size, prehash, hash,
                        hash_length, signature, signature_length);
}

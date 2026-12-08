/*
 * SPDX-License-Identifier: MIT
 *
 * PQCP ML-KEM transparent PSA crypto driver (FIPS 203), backed by
 * mlkem-native. See pqcp_mlkem_psa_driver.h for the key formats.
 */

#include <string.h>

#include <psa/crypto.h>
#include <mbedtls/platform_util.h>

#include "pqcp_mlkem_psa_driver.h"
#include "pqcp_mlkem_native.h"

#if !defined(PSA_ALG_ML_KEM)
/* TF-PSA-Crypto without the ML-KEM identifier patch. */
#include <pqcp_zephyr/psa_pqc_ids.h>
#endif

#define MLKEM_SEED_SIZE   64u
#define MLKEM_COINS_SIZE  32u
#define MLKEM_SS_SIZE     32u
#define MLKEM_PK_MAX      1568u
#define MLKEM_SK_MAX      3168u

typedef struct {
    size_t bits;
    size_t pk_size;
    size_t sk_size;
    size_t ct_size;
    int (*keypair_derand)(uint8_t *pk, uint8_t *sk, const uint8_t *coins);
    int (*enc_derand)(uint8_t *ct, uint8_t *ss, const uint8_t *pk,
                      const uint8_t *coins);
    int (*dec)(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);
    int (*check_pk)(const uint8_t *pk);
} mlkem_params_t;

/* Thin adapters: mlkem-native takes fixed-size array parameters. */
#define MLKEM_ADAPT(L)                                                           \
    static int kp_##L(uint8_t *pk, uint8_t *sk, const uint8_t *c)               \
    { return pqcp_psa_mlkem##L##_keypair_derand(pk, sk, c); }                    \
    static int enc_##L(uint8_t *ct, uint8_t *ss, const uint8_t *pk,              \
                       const uint8_t *c)                                         \
    { return pqcp_psa_mlkem##L##_enc_derand(ct, ss, pk, c); }                    \
    static int dec_##L(uint8_t *ss, const uint8_t *ct, const uint8_t *sk)        \
    { return pqcp_psa_mlkem##L##_dec(ss, ct, sk); }                              \
    static int chk_##L(const uint8_t *pk)                                        \
    { return pqcp_psa_mlkem##L##_check_pk(pk); }

MLKEM_ADAPT(512)
MLKEM_ADAPT(768)
MLKEM_ADAPT(1024)

static const mlkem_params_t mlkem_params[] = {
    { 512,  800,  1632, 768,  kp_512,  enc_512,  dec_512,  chk_512  },
    { 768,  1184, 2400, 1088, kp_768,  enc_768,  dec_768,  chk_768  },
    { 1024, 1568, 3168, 1568, kp_1024, enc_1024, dec_1024, chk_1024 },
};

static const mlkem_params_t *mlkem_params_for_bits(size_t bits)
{
    for (size_t i = 0; i < sizeof(mlkem_params) / sizeof(mlkem_params[0]); i++) {
        if (mlkem_params[i].bits == bits) {
            return &mlkem_params[i];
        }
    }
    return NULL;
}

/* Recover the parameter set from the key data when key_bits is 0 on import. */
static const mlkem_params_t *mlkem_params_for_import(psa_key_type_t type,
                                                     size_t bits, size_t length)
{
    if (bits != 0u) {
        return mlkem_params_for_bits(bits);
    }
    if (type == PSA_KEY_TYPE_ML_KEM_KEY_PAIR) {
        return NULL; /* the seed length does not identify the parameter set */
    }
    for (size_t i = 0; i < sizeof(mlkem_params) / sizeof(mlkem_params[0]); i++) {
        if (mlkem_params[i].pk_size == length) {
            return &mlkem_params[i];
        }
    }
    return NULL;
}

#if defined(PQCP_MLKEM_PSA_TEST_HOOKS)
static uint8_t test_coins[MLKEM_SEED_SIZE];
static size_t test_coins_len;

void pqcp_mlkem_psa_test_set_coins(const uint8_t *coins, size_t length)
{
    if ((coins == NULL) || (length > sizeof(test_coins))) {
        test_coins_len = 0;
        return;
    }
    memcpy(test_coins, coins, length);
    test_coins_len = length;
}
#endif

static psa_status_t mlkem_random(uint8_t *out, size_t length)
{
#if defined(PQCP_MLKEM_PSA_TEST_HOOKS)
    if (test_coins_len == length) {
        memcpy(out, test_coins, length);
        mbedtls_platform_zeroize(test_coins, sizeof(test_coins));
        test_coins_len = 0;
        return PSA_SUCCESS;
    }
#endif
    return psa_generate_random(out, length);
}

/* Expand the stored seed into (ek, dk). The caller wipes dk. */
static psa_status_t mlkem_expand(const mlkem_params_t *p, const uint8_t *seed,
                                 uint8_t *pk, uint8_t *sk)
{
    return (p->keypair_derand(pk, sk, seed) == 0) ?
           PSA_SUCCESS : PSA_ERROR_CORRUPTION_DETECTED;
}

static psa_status_t mlkem_check_attributes(const psa_key_attributes_t *attributes,
                                           const mlkem_params_t **params)
{
    psa_key_type_t type = psa_get_key_type(attributes);

    if (!PSA_KEY_TYPE_IS_ML_KEM(type)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    *params = mlkem_params_for_bits(psa_get_key_bits(attributes));
    return (*params == NULL) ? PSA_ERROR_NOT_SUPPORTED : PSA_SUCCESS;
}

psa_status_t pqcp_mlkem_psa_generate_key(const psa_key_attributes_t *attributes,
                                     uint8_t *key_buffer, size_t key_buffer_size,
                                     size_t *key_buffer_length)
{
    const mlkem_params_t *p;
    psa_status_t status = mlkem_check_attributes(attributes, &p);

    if (status != PSA_SUCCESS) {
        return status;
    }
    if (psa_get_key_type(attributes) != PSA_KEY_TYPE_ML_KEM_KEY_PAIR) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if (key_buffer_size < MLKEM_SEED_SIZE) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }
    status = mlkem_random(key_buffer, MLKEM_SEED_SIZE);
    if (status != PSA_SUCCESS) {
        mbedtls_platform_zeroize(key_buffer, MLKEM_SEED_SIZE);
        return status;
    }
    *key_buffer_length = MLKEM_SEED_SIZE;
    return PSA_SUCCESS;
}

psa_status_t pqcp_mlkem_psa_import_key(const psa_key_attributes_t *attributes,
                                   const uint8_t *data, size_t data_length,
                                   uint8_t *key_buffer, size_t key_buffer_size,
                                   size_t *key_buffer_length, size_t *bits)
{
    psa_key_type_t type = psa_get_key_type(attributes);
    const mlkem_params_t *p;
    size_t want;

    if (!PSA_KEY_TYPE_IS_ML_KEM(type)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    p = mlkem_params_for_import(type, psa_get_key_bits(attributes), data_length);
    if (p == NULL) {
        return (psa_get_key_bits(attributes) == 0u) ?
               PSA_ERROR_INVALID_ARGUMENT : PSA_ERROR_NOT_SUPPORTED;
    }
    want = (type == PSA_KEY_TYPE_ML_KEM_KEY_PAIR) ? MLKEM_SEED_SIZE : p->pk_size;
    if (data_length != want) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (key_buffer_size < want) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }
    /* FIPS 203 section 7.2 input check on encapsulation keys. */
    if ((type == PSA_KEY_TYPE_ML_KEM_PUBLIC_KEY) && (p->check_pk(data) != 0)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    memcpy(key_buffer, data, want);
    *key_buffer_length = want;
    *bits = p->bits;
    return PSA_SUCCESS;
}

psa_status_t pqcp_mlkem_psa_export_key(const psa_key_attributes_t *attributes,
                                   const uint8_t *key_buffer, size_t key_buffer_size,
                                   uint8_t *data, size_t data_size,
                                   size_t *data_length)
{
    const mlkem_params_t *p;
    psa_status_t status = mlkem_check_attributes(attributes, &p);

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

psa_status_t pqcp_mlkem_psa_export_public_key(const psa_key_attributes_t *attributes,
                                          const uint8_t *key_buffer,
                                          size_t key_buffer_size,
                                          uint8_t *data, size_t data_size,
                                          size_t *data_length)
{
    const mlkem_params_t *p;
    psa_status_t status = mlkem_check_attributes(attributes, &p);
    uint8_t sk[MLKEM_SK_MAX];

    if (status != PSA_SUCCESS) {
        return status;
    }
    if (data_size < p->pk_size) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }
    if (psa_get_key_type(attributes) == PSA_KEY_TYPE_ML_KEM_PUBLIC_KEY) {
        if (key_buffer_size != p->pk_size) {
            return PSA_ERROR_CORRUPTION_DETECTED;
        }
        memcpy(data, key_buffer, p->pk_size);
    } else {
        if (key_buffer_size != MLKEM_SEED_SIZE) {
            return PSA_ERROR_CORRUPTION_DETECTED;
        }
        status = mlkem_expand(p, key_buffer, data, sk);
        mbedtls_platform_zeroize(sk, sizeof(sk));
        if (status != PSA_SUCCESS) {
            return status;
        }
    }
    *data_length = p->pk_size;
    return PSA_SUCCESS;
}

psa_status_t pqcp_mlkem_psa_encapsulate(const psa_key_attributes_t *attributes,
                                    const uint8_t *key_buffer, size_t key_buffer_size,
                                    psa_algorithm_t alg,
                                    uint8_t *ciphertext, size_t ciphertext_size,
                                    size_t *ciphertext_length,
                                    uint8_t *shared_secret, size_t shared_secret_size,
                                    size_t *shared_secret_length)
{
    const mlkem_params_t *p;
    psa_status_t status = mlkem_check_attributes(attributes, &p);
    uint8_t pk_buf[MLKEM_PK_MAX];
    uint8_t sk[MLKEM_SK_MAX];
    uint8_t coins[MLKEM_COINS_SIZE];
    const uint8_t *pk = key_buffer;

    if (status != PSA_SUCCESS) {
        return status;
    }
    if (alg != PSA_ALG_ML_KEM) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if ((ciphertext_size < p->ct_size) || (shared_secret_size < MLKEM_SS_SIZE)) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }
    if (psa_get_key_type(attributes) == PSA_KEY_TYPE_ML_KEM_KEY_PAIR) {
        if (key_buffer_size != MLKEM_SEED_SIZE) {
            return PSA_ERROR_CORRUPTION_DETECTED;
        }
        status = mlkem_expand(p, key_buffer, pk_buf, sk);
        mbedtls_platform_zeroize(sk, sizeof(sk));
        if (status != PSA_SUCCESS) {
            return status;
        }
        pk = pk_buf;
    } else if (key_buffer_size != p->pk_size) {
        return PSA_ERROR_CORRUPTION_DETECTED;
    }

    status = mlkem_random(coins, sizeof(coins));
    if (status == PSA_SUCCESS) {
        status = (p->enc_derand(ciphertext, shared_secret, pk, coins) == 0) ?
                 PSA_SUCCESS : PSA_ERROR_INVALID_ARGUMENT;
    }
    mbedtls_platform_zeroize(coins, sizeof(coins));
    if (status != PSA_SUCCESS) {
        mbedtls_platform_zeroize(shared_secret, shared_secret_size);
        return status;
    }
    *ciphertext_length = p->ct_size;
    *shared_secret_length = MLKEM_SS_SIZE;
    return PSA_SUCCESS;
}

psa_status_t pqcp_mlkem_psa_decapsulate(const psa_key_attributes_t *attributes,
                                    const uint8_t *key_buffer, size_t key_buffer_size,
                                    psa_algorithm_t alg,
                                    const uint8_t *ciphertext, size_t ciphertext_length,
                                    uint8_t *shared_secret, size_t shared_secret_size,
                                    size_t *shared_secret_length)
{
    const mlkem_params_t *p;
    psa_status_t status = mlkem_check_attributes(attributes, &p);
    uint8_t pk[MLKEM_PK_MAX];
    uint8_t sk[MLKEM_SK_MAX];

    if (status != PSA_SUCCESS) {
        return status;
    }
    if (alg != PSA_ALG_ML_KEM) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if (psa_get_key_type(attributes) != PSA_KEY_TYPE_ML_KEM_KEY_PAIR) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (key_buffer_size != MLKEM_SEED_SIZE) {
        return PSA_ERROR_CORRUPTION_DETECTED;
    }
    if (ciphertext_length != p->ct_size) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (shared_secret_size < MLKEM_SS_SIZE) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }
    status = mlkem_expand(p, key_buffer, pk, sk);
    if (status == PSA_SUCCESS) {
        /* Implicit rejection: an invalid ciphertext still yields a
         * pseudo-random shared secret and success. */
        status = (p->dec(shared_secret, ciphertext, sk) == 0) ?
                 PSA_SUCCESS : PSA_ERROR_CORRUPTION_DETECTED;
    }
    mbedtls_platform_zeroize(sk, sizeof(sk));
    if (status != PSA_SUCCESS) {
        mbedtls_platform_zeroize(shared_secret, shared_secret_size);
        return status;
    }
    *shared_secret_length = MLKEM_SS_SIZE;
    return PSA_SUCCESS;
}

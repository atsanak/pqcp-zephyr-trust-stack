/*
 * SPDX-License-Identifier: MIT
 *
 * Host tests of ML-DSA through the PSA Crypto API, plus the differential
 * check against TF-PSA-Crypto's own mldsa-native build (ML-DSA-87,
 * TF_PSA_CRYPTO_PQCP_MLDSA_87_ENABLED):
 *   - same seed -> byte-identical public key;
 *   - deterministic pure ML-DSA -> byte-identical signature;
 *   - each side verifies the other's signature, and both reject a
 *     modified one.
 * ACVP sigVer vectors carry a context string, which the PSA API does not
 * take (the PQC Extension fixes it to empty), so they are replayed against
 * the driver's mldsa-native build directly.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <psa/crypto.h>
#include "pqcp_mldsa_native.h"
#include "psa_mldsa_acvp_vectors.h"

/* TF-PSA-Crypto drivers/pqcp (wrap_mldsa_native.c), ML-DSA-87. */
int tf_psa_crypto_pqcp_mldsa87_keypair_internal(uint8_t *pk, uint8_t *sk,
                                                const uint8_t *seed);
int tf_psa_crypto_pqcp_mldsa87_signature_internal(
    uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen,
    const uint8_t *pre, size_t prelen, const uint8_t *rnd, const uint8_t *sk,
    int externalmu);
int tf_psa_crypto_pqcp_mldsa87_verify(const uint8_t *sig, size_t siglen,
                                      const uint8_t *m, size_t mlen,
                                      const uint8_t *ctx, size_t ctxlen,
                                      const uint8_t *pk);

static int passed, failed;
#define CHECK(cond, ...)                                                  \
    do {                                                                  \
        if (cond) { passed++; } else {                                    \
            failed++; printf("FAIL %s:%d: ", __func__, __LINE__);         \
            printf(__VA_ARGS__); printf("\n"); }                          \
    } while (0)

static const size_t bits[] = { 128, 192, 256 };
static const size_t sig_sizes[] = { 2420, 3309, 4627 };

static psa_key_id_t key(psa_key_type_t type, size_t b, psa_algorithm_t alg,
                        psa_key_usage_t usage, const uint8_t *data, size_t len,
                        psa_status_t *st)
{
    psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t id = 0;

    psa_set_key_type(&a, type);
    psa_set_key_bits(&a, b);
    psa_set_key_algorithm(&a, alg);
    psa_set_key_usage_flags(&a, usage);
    *st = data ? psa_import_key(&a, data, len, &id) : psa_generate_key(&a, &id);
    return id;
}

static size_t unhex(const char *h, uint8_t *out, size_t max)
{
    size_t n = strlen(h) / 2;
    if (n > max) {
        abort();
    }
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        sscanf(h + 2 * i, "%2x", &v);
        out[i] = (uint8_t)v;
    }
    return n;
}

static void test_round_trip(void)
{
    static uint8_t sig[PSA_SIGNATURE_MAX_SIZE], pk[PSA_EXPORT_PUBLIC_KEY_MAX_SIZE];
    static const uint8_t msg[] = "PSA ML-DSA round trip";
    psa_status_t st;

    for (size_t i = 0; i < 3; i++) {
        size_t sig_len = 0, pk_len = 0, seed_len = 0;
        uint8_t seed[32];
        psa_key_id_t pair = key(PSA_KEY_TYPE_ML_DSA_KEY_PAIR, bits[i], PSA_ALG_ML_DSA,
                                PSA_KEY_USAGE_SIGN_MESSAGE | PSA_KEY_USAGE_VERIFY_MESSAGE |
                                PSA_KEY_USAGE_EXPORT, NULL, 0, &st);
        psa_key_id_t pub;

        CHECK(st == PSA_SUCCESS, "generate %zu: %d", bits[i], (int)st);
        st = psa_sign_message(pair, PSA_ALG_ML_DSA, msg, sizeof(msg), sig, sizeof(sig),
                              &sig_len);
        CHECK(st == PSA_SUCCESS && sig_len == sig_sizes[i] &&
              sig_len == PSA_SIGN_OUTPUT_SIZE(PSA_KEY_TYPE_ML_DSA_KEY_PAIR, bits[i],
                                              PSA_ALG_ML_DSA),
              "sign %zu: %d len %zu", bits[i], (int)st, sig_len);
        st = psa_export_public_key(pair, pk, sizeof(pk), &pk_len);
        CHECK(st == PSA_SUCCESS, "export public %zu", bits[i]);
        pub = key(PSA_KEY_TYPE_ML_DSA_PUBLIC_KEY, 0, PSA_ALG_ML_DSA,
                  PSA_KEY_USAGE_VERIFY_MESSAGE, pk, pk_len, &st);
        CHECK(st == PSA_SUCCESS, "import public %zu: %d", bits[i], (int)st);
        CHECK(psa_verify_message(pub, PSA_ALG_ML_DSA, msg, sizeof(msg), sig, sig_len) ==
              PSA_SUCCESS, "verify %zu", bits[i]);
        sig[7] ^= 0x20;
        CHECK(psa_verify_message(pub, PSA_ALG_ML_DSA, msg, sizeof(msg), sig, sig_len) ==
              PSA_ERROR_INVALID_SIGNATURE, "modified signature accepted %zu", bits[i]);
        CHECK(psa_export_key(pair, seed, sizeof(seed), &seed_len) == PSA_SUCCESS &&
              seed_len == 32, "seed export %zu", bits[i]);
        CHECK(psa_sign_hash(pair, PSA_ALG_ML_DSA, msg, 32, sig, sizeof(sig), &sig_len) ==
              PSA_ERROR_INVALID_ARGUMENT, "pure ML-DSA via sign_hash %zu", bits[i]);
        psa_destroy_key(pub);
        psa_destroy_key(pair);
    }
}

static void test_hash_ml_dsa(void)
{
    static uint8_t sig[PSA_SIGNATURE_MAX_SIZE];
    static const uint8_t msg[] = "HashML-DSA message";
    const psa_algorithm_t alg = PSA_ALG_HASH_ML_DSA(PSA_ALG_SHA_256);
    uint8_t digest[32];
    size_t sig_len = 0, dlen = 0;
    psa_status_t st;
    psa_key_id_t pair = key(PSA_KEY_TYPE_ML_DSA_KEY_PAIR, 192, alg,
                            PSA_KEY_USAGE_SIGN_MESSAGE | PSA_KEY_USAGE_VERIFY_MESSAGE |
                            PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_VERIFY_HASH,
                            NULL, 0, &st);

    CHECK(st == PSA_SUCCESS, "generate: %d", (int)st);
    /* Message interface: the core hashes, the driver signs the digest. */
    st = psa_sign_message(pair, alg, msg, sizeof(msg), sig, sizeof(sig), &sig_len);
    CHECK(st == PSA_SUCCESS, "HashML-DSA sign_message: %d", (int)st);
    psa_hash_compute(PSA_ALG_SHA_256, msg, sizeof(msg), digest, sizeof(digest), &dlen);
    CHECK(psa_verify_hash(pair, alg, digest, dlen, sig, sig_len) == PSA_SUCCESS,
          "verify_hash of a sign_message signature");
    st = psa_sign_hash(pair, alg, digest, dlen, sig, sizeof(sig), &sig_len);
    CHECK(st == PSA_SUCCESS && psa_verify_message(pair, alg, msg, sizeof(msg), sig,
                                                  sig_len) == PSA_SUCCESS,
          "sign_hash then verify_message: %d", (int)st);
    CHECK(psa_verify_hash(pair, alg, digest, dlen - 1, sig, sig_len) ==
          PSA_ERROR_INVALID_ARGUMENT, "short digest");
    psa_destroy_key(pair);
}

static void test_policy(void)
{
    static uint8_t sig[PSA_SIGNATURE_MAX_SIZE];
    size_t sig_len = 0;
    psa_status_t st;
    psa_key_id_t verify_only = key(PSA_KEY_TYPE_ML_DSA_KEY_PAIR, 128, PSA_ALG_ML_DSA,
                                   PSA_KEY_USAGE_VERIFY_MESSAGE, NULL, 0, &st);

    CHECK(psa_sign_message(verify_only, PSA_ALG_ML_DSA, sig, 1, sig, sizeof(sig),
                           &sig_len) == PSA_ERROR_NOT_PERMITTED, "sign without usage");
    CHECK(psa_sign_message(verify_only, PSA_ALG_DETERMINISTIC_ML_DSA, sig, 1, sig,
                           sizeof(sig), &sig_len) == PSA_ERROR_NOT_PERMITTED,
          "sign with another algorithm");
    (void)key(PSA_KEY_TYPE_ML_DSA_KEY_PAIR, 160, PSA_ALG_ML_DSA,
              PSA_KEY_USAGE_SIGN_MESSAGE, NULL, 0, &st);
    CHECK(st == PSA_ERROR_NOT_SUPPORTED, "160-bit ML-DSA: %d", (int)st);
    psa_destroy_key(verify_only);
}

static void test_differential(void)
{
    static uint8_t pk_a[2592], pk_b[2592], sk_b[4896], sig_a[4627], sig_b[4627];
    static const uint8_t pre[2] = { 0, 0 };
    static const uint8_t rnd[32] = { 0 };
    int bytes_equal_pk = 0, bytes_equal_sig = 0, cross = 0, total = 0;

    for (unsigned t = 0; t < 32; t++) {
        uint8_t seed[32], msg[200];
        size_t mlen = (size_t)(t * 6), pk_len = 0, sig_len = 0, siglen_b = 0;
        psa_status_t st;
        psa_key_id_t pair;

        for (size_t i = 0; i < sizeof(seed); i++) {
            seed[i] = (uint8_t)(t * 31 + i * 7 + 1);
        }
        for (size_t i = 0; i < mlen; i++) {
            msg[i] = (uint8_t)(t ^ (i * 13));
        }
        pair = key(PSA_KEY_TYPE_ML_DSA_KEY_PAIR, 256, PSA_ALG_DETERMINISTIC_ML_DSA,
                   PSA_KEY_USAGE_SIGN_MESSAGE | PSA_KEY_USAGE_VERIFY_MESSAGE,
                   seed, sizeof(seed), &st);
        if (st != PSA_SUCCESS ||
            psa_export_public_key(pair, pk_a, sizeof(pk_a), &pk_len) != PSA_SUCCESS ||
            psa_sign_message(pair, PSA_ALG_DETERMINISTIC_ML_DSA, msg, mlen, sig_a,
                             sizeof(sig_a), &sig_len) != PSA_SUCCESS ||
            tf_psa_crypto_pqcp_mldsa87_keypair_internal(pk_b, sk_b, seed) != 0 ||
            tf_psa_crypto_pqcp_mldsa87_signature_internal(sig_b, &siglen_b, msg, mlen,
                                                          pre, sizeof(pre), rnd, sk_b,
                                                          0) != 0) {
            CHECK(0, "differential case %u could not run", t);
            continue;
        }
        total++;
        bytes_equal_pk += (pk_len == sizeof(pk_b) && memcmp(pk_a, pk_b, pk_len) == 0);
        bytes_equal_sig += (sig_len == siglen_b && memcmp(sig_a, sig_b, sig_len) == 0);
        cross += (tf_psa_crypto_pqcp_mldsa87_verify(sig_a, sig_len, msg, mlen, NULL, 0,
                                                    pk_b) == 0) &&
                 (psa_verify_message(pair, PSA_ALG_DETERMINISTIC_ML_DSA, msg, mlen,
                                     sig_b, siglen_b) == PSA_SUCCESS);
        sig_b[100] ^= 1;
        CHECK(tf_psa_crypto_pqcp_mldsa87_verify(sig_b, siglen_b, msg, mlen, NULL, 0,
                                                pk_b) != 0 &&
              psa_verify_message(pair, PSA_ALG_DETERMINISTIC_ML_DSA, msg, mlen, sig_b,
                                 siglen_b) == PSA_ERROR_INVALID_SIGNATURE,
              "modified signature accepted in case %u", t);
        psa_destroy_key(pair);
    }
    CHECK(total == 32 && bytes_equal_pk == total && bytes_equal_sig == total &&
          cross == total, "differential: %d/%d pk equal, %d sig equal, %d cross-verified",
          bytes_equal_pk, total, bytes_equal_sig, cross);
    printf("ML-DSA-87 differential vs TF-PSA-Crypto: %d cases, %d public keys equal, "
           "%d signatures equal, %d cross-verified\n", total, bytes_equal_pk,
           bytes_equal_sig, cross);
}

static int native_verify(unsigned level, const uint8_t *sig, size_t siglen,
                         const uint8_t *m, size_t mlen, const uint8_t *ctx,
                         size_t ctxlen, const uint8_t *pk)
{
    switch (level) {
    case 44: return pqcp_psa_mldsa44_verify(sig, siglen, m, mlen, ctx, ctxlen, pk);
    case 65: return pqcp_psa_mldsa65_verify(sig, siglen, m, mlen, ctx, ctxlen, pk);
    default: return pqcp_psa_mldsa87_verify(sig, siglen, m, mlen, ctx, ctxlen, pk);
    }
}

static uint8_t *unhex_alloc(const char *h, size_t *len)
{
    size_t n = strlen(h) / 2;
    uint8_t *out = malloc(n ? n : 1);

    if (out == NULL) {
        abort();
    }
    *len = unhex(h, out, n);
    return out;
}

static void test_acvp_sigver(void)
{
    for (size_t i = 0; i < sizeof(ACVP_SIGVER) / sizeof(ACVP_SIGVER[0]); i++) {
        const acvp_sigver_t *v = &ACVP_SIGVER[i];
        size_t pkl, sl, ml, cl;
        uint8_t *pk = unhex_alloc(v->pk, &pkl);
        uint8_t *sig = unhex_alloc(v->sig, &sl);
        uint8_t *msg = unhex_alloc(v->msg, &ml);
        uint8_t *ctx = unhex_alloc(v->ctx, &cl);
        int ok = native_verify(v->level, sig, sl, msg, ml, ctx, cl, pk) == 0;

        CHECK(ok == v->passed, "acvp sigVer ML-DSA-%u tc%u", v->level, v->tc_id);
        free(pk);
        free(sig);
        free(msg);
        free(ctx);
    }
}

int main(void)
{
    if (psa_crypto_init() != PSA_SUCCESS) {
        return 2;
    }
    test_round_trip();
    test_hash_ml_dsa();
    test_policy();
    test_differential();
    test_acvp_sigver();
    printf("PSA ML-DSA host tests: %d passed, %d failed\n", passed, failed);
    return failed ? 1 : 0;
}

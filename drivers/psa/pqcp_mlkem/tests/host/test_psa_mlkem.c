/*
 * SPDX-License-Identifier: MIT
 *
 * Host tests of ML-KEM through the PSA Crypto API only: psa_generate_key,
 * psa_import_key, psa_export_key, psa_export_public_key, psa_encapsulate,
 * psa_decapsulate, psa_destroy_key. Includes ACVP vectors replayed through
 * the PSA API (encapsulation uses the test-only coin hook).
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <psa/crypto.h>
#include "pqcp_mlkem_psa_driver.h"
#include "pqcp_mlkem_native.h"
#include "psa_mlkem_acvp_vectors.h"

static int passed, failed;

#define CHECK(cond, ...)                                     \
    do {                                                     \
        if (cond) {                                          \
            passed++;                                        \
        } else {                                             \
            failed++;                                        \
            printf("FAIL %s:%d: ", __func__, __LINE__);      \
            printf(__VA_ARGS__);                             \
            printf("\n");                                    \
        }                                                    \
    } while (0)

static const unsigned levels[] = { 512, 768, 1024 };

static size_t unhex(const char *hex, uint8_t *out, size_t max)
{
    size_t n = strlen(hex) / 2;
    if (n > max) {
        abort();
    }
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        sscanf(hex + 2 * i, "%2x", &v);
        out[i] = (uint8_t)v;
    }
    return n;
}

static psa_key_id_t make_key(psa_key_type_t type, size_t bits,
                             psa_key_usage_t usage, const uint8_t *data,
                             size_t len, psa_status_t *status)
{
    psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t id = 0;

    psa_set_key_type(&a, type);
    psa_set_key_bits(&a, bits);
    psa_set_key_usage_flags(&a, usage);
    psa_set_key_algorithm(&a, PSA_ALG_ML_KEM);
    *status = (data == NULL) ? psa_generate_key(&a, &id)
                             : psa_import_key(&a, data, len, &id);
    return id;
}

static void secret_attrs(psa_key_attributes_t *a)
{
    *a = psa_key_attributes_init();
    psa_set_key_type(a, PSA_KEY_TYPE_RAW_DATA);
    psa_set_key_usage_flags(a, PSA_KEY_USAGE_EXPORT);
}

static size_t export_secret(psa_key_id_t id, uint8_t out[32])
{
    size_t len = 0;
    if (psa_export_key(id, out, 32, &len) != PSA_SUCCESS) {
        return 0;
    }
    return len;
}

static void test_sizes(void)
{
    CHECK(PSA_EXPORT_KEY_OUTPUT_SIZE(PSA_KEY_TYPE_ML_KEM_KEY_PAIR, 768) == 64, "pair size");
    CHECK(PSA_EXPORT_KEY_OUTPUT_SIZE(PSA_KEY_TYPE_ML_KEM_PUBLIC_KEY, 1024) == 1568, "pub size");
    CHECK(PSA_EXPORT_PUBLIC_KEY_OUTPUT_SIZE(PSA_KEY_TYPE_ML_KEM_KEY_PAIR, 512) == 800, "pub of pair");
    CHECK(PSA_ENCAPSULATE_CIPHERTEXT_SIZE(PSA_KEY_TYPE_ML_KEM_PUBLIC_KEY, 768,
                                          PSA_ALG_ML_KEM) == 1088, "ct size");
    CHECK(PSA_ENCAPSULATE_CIPHERTEXT_MAX_SIZE == 1568, "ct max");
    CHECK(PSA_EXPORT_PUBLIC_KEY_MAX_SIZE >= 1568, "pub max");
    CHECK(PSA_ALG_IS_KEY_ENCAPSULATION(PSA_ALG_ML_KEM), "kem category");
}

static void test_round_trip(unsigned bits)
{
    psa_status_t st;
    psa_key_attributes_t sa;
    psa_key_id_t pair, ss1 = 0, ss2 = 0, reimported;
    uint8_t ct[PSA_ENCAPSULATE_CIPHERTEXT_MAX_SIZE], pk[1568], pk2[1568];
    uint8_t seed[64], k1[32], k2[32];
    size_t ct_len = 0, pk_len = 0, pk2_len = 0, seed_len = 0;

    pair = make_key(PSA_KEY_TYPE_ML_KEM_KEY_PAIR, bits,
                    PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT |
                    PSA_KEY_USAGE_EXPORT, NULL, 0, &st);
    CHECK(st == PSA_SUCCESS, "generate %u: %d", bits, (int)st);

    st = psa_export_public_key(pair, pk, sizeof(pk), &pk_len);
    CHECK(st == PSA_SUCCESS && pk_len ==
          PSA_EXPORT_PUBLIC_KEY_OUTPUT_SIZE(PSA_KEY_TYPE_ML_KEM_KEY_PAIR, bits),
          "export public %u: %d len %zu", bits, (int)st, pk_len);

    secret_attrs(&sa);
    st = psa_encapsulate(pair, PSA_ALG_ML_KEM, &sa, &ss1, ct, sizeof(ct), &ct_len);
    CHECK(st == PSA_SUCCESS && ct_len == PSA_ENCAPSULATE_CIPHERTEXT_SIZE(
              PSA_KEY_TYPE_ML_KEM_KEY_PAIR, bits, PSA_ALG_ML_KEM),
          "encapsulate %u: %d len %zu", bits, (int)st, ct_len);

    st = psa_decapsulate(pair, PSA_ALG_ML_KEM, ct, ct_len, &sa, &ss2);
    CHECK(st == PSA_SUCCESS, "decapsulate %u: %d", bits, (int)st);
    CHECK(export_secret(ss1, k1) == 32 && export_secret(ss2, k2) == 32 &&
          memcmp(k1, k2, 32) == 0, "shared secrets differ at %u", bits);

    /* Implicit rejection: a modified ciphertext still decapsulates. */
    psa_destroy_key(ss2);
    ct[0] ^= 1;
    st = psa_decapsulate(pair, PSA_ALG_ML_KEM, ct, ct_len, &sa, &ss2);
    CHECK(st == PSA_SUCCESS && export_secret(ss2, k2) == 32 &&
          memcmp(k1, k2, 32) != 0, "implicit rejection at %u", bits);

    /* The key pair exports as its 64-byte seed and re-imports. */
    st = psa_export_key(pair, seed, sizeof(seed), &seed_len);
    CHECK(st == PSA_SUCCESS && seed_len == 64, "export seed %u: %d", bits, (int)st);
    reimported = make_key(PSA_KEY_TYPE_ML_KEM_KEY_PAIR, bits,
                          PSA_KEY_USAGE_DECRYPT, seed, seed_len, &st);
    CHECK(st == PSA_SUCCESS, "reimport seed %u: %d", bits, (int)st);
    st = psa_export_public_key(reimported, pk2, sizeof(pk2), &pk2_len);
    CHECK(st == PSA_SUCCESS && pk2_len == pk_len && memcmp(pk, pk2, pk_len) == 0,
          "seed round trip %u", bits);

    psa_destroy_key(ss1);
    psa_destroy_key(ss2);
    psa_destroy_key(reimported);
    CHECK(psa_destroy_key(pair) == PSA_SUCCESS, "destroy %u", bits);
    st = psa_export_public_key(pair, pk, sizeof(pk), &pk_len);
    CHECK(st == PSA_ERROR_INVALID_HANDLE, "use after destroy %u: %d", bits, (int)st);
}

static void test_negative(void)
{
    psa_status_t st;
    psa_key_attributes_t sa;
    psa_key_id_t enc_only, dec_only, pub, out = 0;
    uint8_t ct[1088], pk[1184];
    size_t ct_len = 0, pk_len = 0;

    secret_attrs(&sa);
    enc_only = make_key(PSA_KEY_TYPE_ML_KEM_KEY_PAIR, 768, PSA_KEY_USAGE_ENCRYPT,
                        NULL, 0, &st);
    dec_only = make_key(PSA_KEY_TYPE_ML_KEM_KEY_PAIR, 768, PSA_KEY_USAGE_DECRYPT,
                        NULL, 0, &st);

    st = psa_encapsulate(dec_only, PSA_ALG_ML_KEM, &sa, &out, ct, sizeof(ct), &ct_len);
    CHECK(st == PSA_ERROR_NOT_PERMITTED, "encapsulate without ENCRYPT: %d", (int)st);
    st = psa_encapsulate(enc_only, PSA_ALG_ML_KEM, &sa, &out, ct, sizeof(ct), &ct_len);
    CHECK(st == PSA_SUCCESS, "encapsulate: %d", (int)st);
    psa_destroy_key(out);
    st = psa_decapsulate(enc_only, PSA_ALG_ML_KEM, ct, ct_len, &sa, &out);
    CHECK(st == PSA_ERROR_NOT_PERMITTED, "decapsulate without DECRYPT: %d", (int)st);

    st = psa_decapsulate(dec_only, PSA_ALG_ML_KEM, ct, ct_len - 1, &sa, &out);
    CHECK(st == PSA_ERROR_INVALID_ARGUMENT, "short ciphertext: %d", (int)st);
    st = psa_encapsulate(enc_only, PSA_ALG_ML_KEM, &sa, &out, ct, ct_len - 1, &ct_len);
    CHECK(st == PSA_ERROR_BUFFER_TOO_SMALL, "small ct buffer: %d", (int)st);
    st = psa_encapsulate(enc_only, PSA_ALG_ECDH, &sa, &out, ct, sizeof(ct), &ct_len);
    CHECK(st == PSA_ERROR_INVALID_ARGUMENT, "non-KEM algorithm: %d", (int)st);

    st = psa_export_public_key(enc_only, pk, sizeof(pk), &pk_len);
    CHECK(st == PSA_SUCCESS, "export pk: %d", (int)st);
    pub = make_key(PSA_KEY_TYPE_ML_KEM_PUBLIC_KEY, 768,
                   PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT, pk, pk_len, &st);
    CHECK(st == PSA_SUCCESS, "import pk: %d", (int)st);
    st = psa_decapsulate(pub, PSA_ALG_ML_KEM, ct, sizeof(ct), &sa, &out);
    CHECK(st == PSA_ERROR_INVALID_ARGUMENT, "decapsulate with public key: %d", (int)st);
    psa_destroy_key(pub);

    /* key_bits 0 on public-key import: recovered from the length. */
    pub = make_key(PSA_KEY_TYPE_ML_KEM_PUBLIC_KEY, 0, PSA_KEY_USAGE_ENCRYPT,
                   pk, pk_len, &st);
    CHECK(st == PSA_SUCCESS, "import pk without bits: %d", (int)st);
    psa_destroy_key(pub);

    /* FIPS 203 section 7.2 modulus check: a coefficient >= q is rejected. */
    pk[0] = 0xff;
    pk[1] = 0xff;
    pub = make_key(PSA_KEY_TYPE_ML_KEM_PUBLIC_KEY, 768, PSA_KEY_USAGE_ENCRYPT,
                   pk, pk_len, &st);
    CHECK(st == PSA_ERROR_INVALID_ARGUMENT, "invalid ek accepted: %d", (int)st);

    (void)make_key(PSA_KEY_TYPE_ML_KEM_KEY_PAIR, 256, PSA_KEY_USAGE_DECRYPT,
                   NULL, 0, &st);
    CHECK(st == PSA_ERROR_NOT_SUPPORTED, "256-bit ML-KEM: %d", (int)st);
    (void)make_key(PSA_KEY_TYPE_ML_KEM_PUBLIC_KEY, 768, PSA_KEY_USAGE_ENCRYPT,
                   NULL, 0, &st);
    CHECK(st == PSA_ERROR_INVALID_ARGUMENT, "generate public key: %d", (int)st);
    (void)make_key(PSA_KEY_TYPE_ML_KEM_KEY_PAIR, 768, PSA_KEY_USAGE_DECRYPT,
                   pk, 63, &st);
    CHECK(st == PSA_ERROR_INVALID_ARGUMENT, "63-byte seed: %d", (int)st);

    psa_destroy_key(enc_only);
    psa_destroy_key(dec_only);
}

static int native_dec(unsigned bits, uint8_t *ss, const uint8_t *ct, const uint8_t *dk)
{
    switch (bits) {
    case 512: return pqcp_psa_mlkem512_dec(ss, ct, dk);
    case 768: return pqcp_psa_mlkem768_dec(ss, ct, dk);
    default:  return pqcp_psa_mlkem1024_dec(ss, ct, dk);
    }
}

static void test_acvp(void)
{
    static uint8_t a[3200], b[3200], c[1568], dk[3200], k[32], got[1568];
    psa_status_t st;
    psa_key_attributes_t sa;

    secret_attrs(&sa);
    for (size_t i = 0; i < sizeof(ACVP_KEYGEN) / sizeof(ACVP_KEYGEN[0]); i++) {
        const acvp_keygen_t *v = &ACVP_KEYGEN[i];
        size_t n, len = 0, ct_len = 0;
        psa_key_id_t pair, s1 = 0, s2 = 0;
        uint8_t k1[32], k2[32], kn[32];

        unhex(v->d, a, 32);
        unhex(v->z, a + 32, 32);
        pair = make_key(PSA_KEY_TYPE_ML_KEM_KEY_PAIR, v->bits,
                        PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT, a, 64, &st);
        CHECK(st == PSA_SUCCESS, "acvp keygen import tc%u: %d", v->tc_id, (int)st);
        n = unhex(v->ek, b, sizeof(b));
        st = psa_export_public_key(pair, got, sizeof(got), &len);
        CHECK(st == PSA_SUCCESS && len == n && memcmp(got, b, n) == 0,
              "acvp keygen ek tc%u", v->tc_id);

        /* Decapsulation: the PSA key (seed form) and the ACVP expanded dk
         * must agree on a fresh ciphertext. */
        unhex(v->dk, dk, sizeof(dk));
        st = psa_encapsulate(pair, PSA_ALG_ML_KEM, &sa, &s1, c, sizeof(c), &ct_len);
        CHECK(st == PSA_SUCCESS, "acvp encapsulate tc%u: %d", v->tc_id, (int)st);
        st = psa_decapsulate(pair, PSA_ALG_ML_KEM, c, ct_len, &sa, &s2);
        CHECK(st == PSA_SUCCESS && native_dec(v->bits, kn, c, dk) == 0 &&
              export_secret(s1, k1) == 32 && export_secret(s2, k2) == 32 &&
              memcmp(k1, k2, 32) == 0 && memcmp(k2, kn, 32) == 0,
              "acvp decapsulation against vector dk tc%u", v->tc_id);
        psa_destroy_key(s1);
        psa_destroy_key(s2);
        psa_destroy_key(pair);
    }

    for (size_t i = 0; i < sizeof(ACVP_ENCAPS) / sizeof(ACVP_ENCAPS[0]); i++) {
        const acvp_encaps_t *v = &ACVP_ENCAPS[i];
        size_t ek_len = unhex(v->ek, a, sizeof(a));
        size_t c_len = unhex(v->c, c, sizeof(c));
        size_t ct_len = 0;
        uint8_t m[32], out[32];
        psa_key_id_t pub, s = 0;

        unhex(v->k, k, sizeof(k));
        unhex(v->m, m, sizeof(m));
        pub = make_key(PSA_KEY_TYPE_ML_KEM_PUBLIC_KEY, v->bits,
                       PSA_KEY_USAGE_ENCRYPT, a, ek_len, &st);
        CHECK(st == PSA_SUCCESS, "acvp encaps import tc%u: %d", v->tc_id, (int)st);
        pqcp_mlkem_psa_test_set_coins(m, sizeof(m));
        st = psa_encapsulate(pub, PSA_ALG_ML_KEM, &sa, &s, got, sizeof(got), &ct_len);
        CHECK(st == PSA_SUCCESS && ct_len == c_len && memcmp(got, c, c_len) == 0 &&
              export_secret(s, out) == 32 && memcmp(out, k, 32) == 0,
              "acvp encapsulation tc%u", v->tc_id);
        psa_destroy_key(s);
        psa_destroy_key(pub);
    }
}

int main(void)
{
    if (psa_crypto_init() != PSA_SUCCESS) {
        printf("psa_crypto_init failed\n");
        return 2;
    }
    test_sizes();
    for (size_t i = 0; i < sizeof(levels) / sizeof(levels[0]); i++) {
        test_round_trip(levels[i]);
    }
    test_negative();
    test_acvp();
    printf("PSA ML-KEM host tests: %d passed, %d failed\n", passed, failed);
    return failed ? 1 : 0;
}

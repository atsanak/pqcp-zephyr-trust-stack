/*
 * SPDX-License-Identifier: MIT
 *
 * PQCP KAT Deterministic Sample
 *
 * Known-answer checks through the PSA Crypto API only. Determinism comes
 * from the PSA key formats, not from a test RNG: an ML-KEM key pair is
 * imported as its seed d || z and an ML-DSA key pair as its seed xi, and
 * PSA_ALG_DETERMINISTIC_ML_DSA signs without randomness. The ML-KEM-768
 * public key derived from the ACVP keyGen seed must equal the ACVP ek.
 */

#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>
#include <psa/crypto.h>

/* ACVP ML-KEM-768 keyGen vector (tests/ztest_acvp_kat/src/kat_vectors.h). */
#include "kat_vectors.h"

#include <string.h>

/*
 * Known test vectors
 * In a real implementation, these would come from NIST ACVP vectors
 */

/* Test seed for ML-KEM (d || z, 64 bytes) */
static const uint8_t mlkem_seed[64] = {
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
    0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
    0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
    0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30,
    0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38,
    0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40
};

/* Test seed for ML-DSA (xi, 32 bytes) */
static const uint8_t mldsa_seed[32] = {
    0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8,
    0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf, 0xb0,
    0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8,
    0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf, 0xc0
};


/* Test message for signing */
static const uint8_t test_message[] = "KAT test message for ML-DSA";

/* Counters */
static int tests_passed;
static int tests_failed;

static void check(bool ok, const char *pass, const char *fail_msg)
{
    if (ok) {
        printk("PASS: %s\n", pass);
        tests_passed++;
    } else {
        printk("FAIL: %s\n", fail_msg);
        tests_failed++;
    }
}

static size_t unhex(const char *hex, uint8_t *out, size_t max)
{
    size_t n = strlen(hex) / 2;

    for (size_t i = 0; i < n && i < max; i++) {
        unsigned int hi = (unsigned int)(hex[2 * i] <= '9' ? hex[2 * i] - '0' :
                                         (hex[2 * i] | 0x20) - 'a' + 10);
        unsigned int lo = (unsigned int)(hex[2 * i + 1] <= '9' ? hex[2 * i + 1] - '0' :
                                         (hex[2 * i + 1] | 0x20) - 'a' + 10);
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return n;
}

static psa_key_id_t import(psa_key_type_t type, size_t bits, psa_algorithm_t alg,
                           psa_key_usage_t usage, const uint8_t *data, size_t len)
{
    psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t id = 0;

    psa_set_key_type(&a, type);
    psa_set_key_bits(&a, bits);
    psa_set_key_algorithm(&a, alg);
    psa_set_key_usage_flags(&a, usage);
    return (psa_import_key(&a, data, len, &id) == PSA_SUCCESS) ? id : 0;
}

static void test_mlkem(void)
{
    static uint8_t pk1[1184], pk2[1184], acvp_pk[1184], ct[1088];
    uint8_t seed[64], ss1[32], ss2[32];
    size_t l1 = 0, l2 = 0, ct_len = 0, n;
    psa_key_attributes_t sa = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t k1, k2, s1 = 0, s2 = 0;

    printk("\n--- ML-KEM-768 (PSA) ---\n");
    k1 = import(PSA_KEY_TYPE_ML_KEM_KEY_PAIR, 768, PSA_ALG_ML_KEM,
                PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT, mlkem_seed, 64);
    k2 = import(PSA_KEY_TYPE_ML_KEM_KEY_PAIR, 768, PSA_ALG_ML_KEM,
                PSA_KEY_USAGE_ENCRYPT, mlkem_seed, 64);
    check(k1 && k2 && psa_export_public_key(k1, pk1, sizeof(pk1), &l1) == PSA_SUCCESS &&
          psa_export_public_key(k2, pk2, sizeof(pk2), &l2) == PSA_SUCCESS &&
          l1 == l2 && memcmp(pk1, pk2, l1) == 0,
          "Deterministic keygen produces identical keys",
          "Deterministic keygen produced different keys");

    psa_set_key_type(&sa, PSA_KEY_TYPE_RAW_DATA);
    psa_set_key_usage_flags(&sa, PSA_KEY_USAGE_EXPORT);
    check(psa_encapsulate(k2, PSA_ALG_ML_KEM, &sa, &s1, ct, sizeof(ct), &ct_len) ==
          PSA_SUCCESS &&
          psa_decapsulate(k1, PSA_ALG_ML_KEM, ct, ct_len, &sa, &s2) == PSA_SUCCESS &&
          psa_export_key(s1, ss1, sizeof(ss1), &l1) == PSA_SUCCESS &&
          psa_export_key(s2, ss2, sizeof(ss2), &l2) == PSA_SUCCESS &&
          memcmp(ss1, ss2, sizeof(ss1)) == 0,
          "Decapsulated shared secret matches encapsulated",
          "Shared secrets don't match");

    unhex(MLKEM768_KEYGEN_D_HEX, seed, 32);
    unhex(MLKEM768_KEYGEN_Z_HEX, seed + 32, 32);
    n = unhex(MLKEM768_KEYGEN_PK_HEX, acvp_pk, sizeof(acvp_pk));
    psa_destroy_key(k2);
    k2 = import(PSA_KEY_TYPE_ML_KEM_KEY_PAIR, 768, PSA_ALG_ML_KEM, PSA_KEY_USAGE_ENCRYPT,
                seed, sizeof(seed));
    check(k2 && psa_export_public_key(k2, pk2, sizeof(pk2), &l2) == PSA_SUCCESS &&
          l2 == n && memcmp(pk2, acvp_pk, n) == 0,
          "ACVP ML-KEM-768 keyGen ek matches",
          "ACVP ML-KEM-768 keyGen ek differs");
    psa_destroy_key(s1);
    psa_destroy_key(s2);
    psa_destroy_key(k1);
    psa_destroy_key(k2);
}

static void test_mldsa(void)
{
    static uint8_t pk[1952], pk2[1952], sig1[3309], sig2[3309];
    size_t l1 = 0, l2 = 0, s1 = 0, s2 = 0;
    const psa_algorithm_t alg = PSA_ALG_DETERMINISTIC_ML_DSA;
    psa_key_id_t k1, k2, pub;

    printk("\n--- ML-DSA-65 (PSA) ---\n");
    k1 = import(PSA_KEY_TYPE_ML_DSA_KEY_PAIR, 192, alg,
                PSA_KEY_USAGE_SIGN_MESSAGE | PSA_KEY_USAGE_VERIFY_MESSAGE, mldsa_seed, 32);
    k2 = import(PSA_KEY_TYPE_ML_DSA_KEY_PAIR, 192, alg, PSA_KEY_USAGE_SIGN_MESSAGE,
                mldsa_seed, 32);
    check(k1 && k2 && psa_export_public_key(k1, pk, sizeof(pk), &l1) == PSA_SUCCESS &&
          psa_export_public_key(k2, pk2, sizeof(pk2), &l2) == PSA_SUCCESS &&
          l1 == l2 && memcmp(pk, pk2, l1) == 0,
          "Deterministic keygen produces identical keys",
          "Deterministic keygen produced different keys");

    check(psa_sign_message(k1, alg, test_message, sizeof(test_message) - 1, sig1,
                           sizeof(sig1), &s1) == PSA_SUCCESS &&
          psa_sign_message(k2, alg, test_message, sizeof(test_message) - 1, sig2,
                           sizeof(sig2), &s2) == PSA_SUCCESS &&
          s1 == s2 && memcmp(sig1, sig2, s1) == 0,
          "Deterministic signing produces identical signatures",
          "Deterministic signing produced different signatures");
    check(psa_verify_message(k1, alg, test_message, sizeof(test_message) - 1, sig1, s1) ==
          PSA_SUCCESS, "Signature verified successfully", "Signature verification failed");

    pk[0] ^= 0x01;
    pub = import(PSA_KEY_TYPE_ML_DSA_PUBLIC_KEY, 192, alg, PSA_KEY_USAGE_VERIFY_MESSAGE,
                 pk, l1);
    check(pub && psa_verify_message(pub, alg, test_message, sizeof(test_message) - 1,
                                    sig1, s1) == PSA_ERROR_INVALID_SIGNATURE,
          "Corrupted key correctly rejected", "Corrupted key not rejected");
    psa_destroy_key(pub);
    psa_destroy_key(k1);
    psa_destroy_key(k2);
}

int main(void)
{
    printk("\n========================================\n");
    printk("  PQCP KAT Deterministic Sample (PSA API)\n");
    printk("========================================\n");

    if (psa_crypto_init() != PSA_SUCCESS) {
        printk("ERROR: psa_crypto_init failed\n");
        return -1;
    }
    test_mlkem();
    test_mldsa();

    printk("\n========================================\n");
    printk("  KAT Summary\n");
    printk("========================================\n");
    printk("Passed: %d\n", tests_passed);
    printk("Failed: %d\n", tests_failed);
    return tests_failed ? -1 : 0;
}

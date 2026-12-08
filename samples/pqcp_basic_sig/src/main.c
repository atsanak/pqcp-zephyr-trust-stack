/*
 * SPDX-License-Identifier: MIT
 *
 * PQCP Basic Signature Sample
 *
 * ML-DSA through the PSA Crypto API only: psa_generate_key,
 * psa_sign_message and psa_verify_message with PSA_ALG_ML_DSA. The PQCP
 * ML-DSA PSA driver (drivers/psa/pqcp_mldsa) does the work.
 *
 * The structured "primitive" metrics keep timing the configured ML-DSA
 * backend through the module benchmark harness; the "psa" metrics time the
 * same operations through the PSA API.
 */

#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>
#include <psa/crypto.h>
#include <pqcp_zephyr/bench.h>
#include <pqcp_zephyr/rng.h>
#include <string.h>

#if defined(CONFIG_PQCP_MLDSA_LEVEL_44) && !defined(CONFIG_PQCP_MLDSA_LEVEL_65) && \
    !defined(CONFIG_PQCP_MLDSA_LEVEL_87) && !defined(CONFIG_PQCP_MLDSA_MULTI_LEVEL)
#define SAMPLE_LEVEL 44
#define SAMPLE_BITS  128
#elif defined(CONFIG_PQCP_MLDSA_LEVEL_87) && !defined(CONFIG_PQCP_MLDSA_LEVEL_44) && \
    !defined(CONFIG_PQCP_MLDSA_LEVEL_65) && !defined(CONFIG_PQCP_MLDSA_MULTI_LEVEL)
#define SAMPLE_LEVEL 87
#define SAMPLE_BITS  256
#else
#define SAMPLE_LEVEL 65
#define SAMPLE_BITS  192
#endif

static const uint8_t test_message[] =
    "The quick brown fox jumps over the lazy dog. "
    "This is a test message for ML-DSA signature verification.";

static void print_hex(const char *label, const uint8_t *data, size_t len)
{
    printk("%s: ", label);
    for (size_t i = 0; i < len && i < 16; i++) {
        printk("%02x", data[i]);
    }
    printk(len > 16 ? "...\n" : "\n");
}

static int fail(const char *what, psa_status_t status)
{
    printk("ERROR: %s failed: %d\n", what, (int)status);
    return -1;
}

int main(void)
{
    static uint8_t pk[PSA_EXPORT_PUBLIC_KEY_MAX_SIZE];
    static uint8_t sig[PSA_SIGNATURE_MAX_SIZE];
    uint8_t modified_msg[sizeof(test_message)];
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t key = 0;
    size_t pk_len = 0, sig_len = 0;
    psa_status_t status;
    uint64_t t, keygen_time, sign_time, verify_time;

    printk("\n========================================\n");
    printk("  PQCP Basic ML-DSA Sample (PSA API)\n");
    printk("========================================\n\n");

    status = psa_crypto_init();
    if (status != PSA_SUCCESS) {
        return fail("psa_crypto_init", status);
    }
    printk("PSA Crypto initialized\n");
    printk("\nUsing ML-DSA-%d (PSA_ALG_ML_DSA, key_bits %d)\n", SAMPLE_LEVEL, SAMPLE_BITS);
    printk("  Public key size: %u bytes\n", (unsigned)PSA_EXPORT_PUBLIC_KEY_OUTPUT_SIZE(
               PSA_KEY_TYPE_ML_DSA_KEY_PAIR, SAMPLE_BITS));
    printk("  Key pair size:   %u bytes (seed xi)\n", (unsigned)PSA_EXPORT_KEY_OUTPUT_SIZE(
               PSA_KEY_TYPE_ML_DSA_KEY_PAIR, SAMPLE_BITS));
    printk("  Signature size:  %u bytes\n\n", (unsigned)PSA_SIGN_OUTPUT_SIZE(
               PSA_KEY_TYPE_ML_DSA_KEY_PAIR, SAMPLE_BITS, PSA_ALG_ML_DSA));

    pqcp_bench_init();

    printk("--- Key Generation ---\n");
    psa_set_key_type(&attr, PSA_KEY_TYPE_ML_DSA_KEY_PAIR);
    psa_set_key_bits(&attr, SAMPLE_BITS);
    psa_set_key_algorithm(&attr, PSA_ALG_ML_DSA);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_MESSAGE | PSA_KEY_USAGE_VERIFY_MESSAGE);
    t = pqcp_bench_start_timing();
    status = psa_generate_key(&attr, &key);
    if (status == PSA_SUCCESS) {
        status = psa_export_public_key(key, pk, sizeof(pk), &pk_len);
    }
    keygen_time = pqcp_bench_end_timing(t);
    if (status != PSA_SUCCESS) {
        return fail("Key generation", status);
    }
    printk("Key generation completed\n");
    print_hex("Public key", pk, pk_len);

    printk("\n--- Signing ---\n");
    printk("Message: \"%s\"\n", (const char *)test_message);
    t = pqcp_bench_start_timing();
    status = psa_sign_message(key, PSA_ALG_ML_DSA, test_message, sizeof(test_message) - 1,
                              sig, sizeof(sig), &sig_len);
    sign_time = pqcp_bench_end_timing(t);
    if (status != PSA_SUCCESS) {
        return fail("Signing", status);
    }
    printk("Signing completed\n");
    print_hex("Signature", sig, sig_len);

    printk("\n--- Verification ---\n");
    t = pqcp_bench_start_timing();
    status = psa_verify_message(key, PSA_ALG_ML_DSA, test_message,
                                sizeof(test_message) - 1, sig, sig_len);
    verify_time = pqcp_bench_end_timing(t);
    if (status != PSA_SUCCESS) {
        printk("FAILURE: Signature verification failed!\n");
        return -1;
    }
    printk("SUCCESS: Signature verified!\n");

    printk("\n--- Tampered Message Test ---\n");
    memcpy(modified_msg, test_message, sizeof(test_message));
    modified_msg[0] ^= 0x01;
    status = psa_verify_message(key, PSA_ALG_ML_DSA, modified_msg,
                                sizeof(modified_msg) - 1, sig, sig_len);
    if (status != PSA_ERROR_INVALID_SIGNATURE) {
        printk("FAILURE: Tampered message was accepted!\n");
        return -1;
    }
    printk("SUCCESS: Tampered message correctly rejected\n");
    psa_destroy_key(key);

    printk("\n--- Summary (PSA API) ---\n");
    printk("Algorithm: ML-DSA-%d\n", SAMPLE_LEVEL);
    printk("KeyGen:    %llu cycles\n", keygen_time);
    printk("Sign:      %llu cycles\n", sign_time);
    printk("Verify:    %llu cycles\n", verify_time);

    printk("\n--- Structured Metrics ---\n");
    PQCP_LOG_CYCLES("psa", "keygen", "MLDSA", SAMPLE_LEVEL, keygen_time);
    PQCP_LOG_CYCLES("psa", "sign", "MLDSA", SAMPLE_LEVEL, sign_time);
    PQCP_LOG_CYCLES("psa", "verify", "MLDSA", SAMPLE_LEVEL, verify_time);

#if defined(CONFIG_PQCP_BENCH)
    {
        static const char *const ops[3] = { "keygen", "sign", "verify" };
        const pqcp_bench_config_t cfg = { .iterations = 1, .warmup = 0,
                                          .use_cycles = 1, .measure_stack = 1 };
        pqcp_bench_result_t r[3];

        if (pqcp_rng_init() == 0 &&
            pqcp_bench_mldsa(SAMPLE_LEVEL, sizeof(test_message) - 1, &cfg, r) == 0) {
            uint32_t stack = 0;
            for (int i = 0; i < 3; i++) {
                PQCP_LOG_CYCLES("primitive", ops[i], "MLDSA", SAMPLE_LEVEL, r[i].avg_cycles);
                PQCP_LOG_TIME_US("primitive", ops[i], "MLDSA", SAMPLE_LEVEL, r[i].avg_us);
                stack = MAX(stack, r[i].stack_used);
            }
            if (stack > 0) {
                PQCP_LOG_STACK("primitive", "total", "MLDSA", SAMPLE_LEVEL, stack);
            }
        }
    }
#endif
    PQCP_LOG_SIZE("primitive", "keygen", "MLDSA", SAMPLE_LEVEL, "pk_size", pk_len);
    PQCP_LOG_SIZE("primitive", "sign", "MLDSA", SAMPLE_LEVEL, "sig_size", sig_len);
    PQCP_LOG_SIZE("primitive", "sign", "MLDSA", SAMPLE_LEVEL, "msg_size",
                  sizeof(test_message) - 1);
    PQCP_LOG_STATUS("primitive", "complete", "MLDSA", SAMPLE_LEVEL, 1);

    printk("\n========================================\n");
    printk("  Sample completed successfully!\n");
    printk("========================================\n");
    return 0;
}

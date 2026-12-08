/*
 * SPDX-License-Identifier: MIT
 *
 * PQCP Basic KEM Sample
 *
 * ML-KEM through the PSA Crypto API only: psa_generate_key,
 * psa_encapsulate and psa_decapsulate, as a Zephyr application should use
 * it. The PQCP ML-KEM PSA driver (drivers/psa/pqcp_mlkem) does the work.
 *
 * The structured "primitive" metrics keep timing the configured ML-KEM
 * backend through the module benchmark harness, so the benchmark matrix
 * and the cost-of-assurance baselines measure what they always measured;
 * the "psa" metrics time the same operations through the PSA API.
 */

#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>
#include <psa/crypto.h>
#include <pqcp_zephyr/bench.h>
#include <pqcp_zephyr/rng.h>
#include <string.h>

#if defined(CONFIG_PQCP_MLKEM_LEVEL_512) && !defined(CONFIG_PQCP_MLKEM_LEVEL_768) && \
    !defined(CONFIG_PQCP_MLKEM_LEVEL_1024) && !defined(CONFIG_PQCP_MLKEM_MULTI_LEVEL)
#define SAMPLE_BITS 512
#elif defined(CONFIG_PQCP_MLKEM_LEVEL_1024) && !defined(CONFIG_PQCP_MLKEM_LEVEL_512) && \
    !defined(CONFIG_PQCP_MLKEM_LEVEL_768) && !defined(CONFIG_PQCP_MLKEM_MULTI_LEVEL)
#define SAMPLE_BITS 1024
#else
#define SAMPLE_BITS 768
#endif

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
    static uint8_t ct[PSA_ENCAPSULATE_CIPHERTEXT_MAX_SIZE];
    uint8_t ss_enc[32], ss_dec[32];
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_attributes_t secret_attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t key = 0, secret_enc = 0, secret_dec = 0;
    size_t pk_len = 0, ct_len = 0, len = 0;
    psa_status_t status;
    uint64_t t, keygen_time, encaps_time, decaps_time;

    printk("\n========================================\n");
    printk("  PQCP Basic ML-KEM Sample (PSA API)\n");
    printk("========================================\n\n");

    status = psa_crypto_init();
    if (status != PSA_SUCCESS) {
        return fail("psa_crypto_init", status);
    }
    printk("PSA Crypto initialized\n");
    printk("\nUsing ML-KEM-%d (PSA_ALG_ML_KEM, key_bits %d)\n", SAMPLE_BITS, SAMPLE_BITS);
    printk("  Public key size: %u bytes\n", (unsigned)PSA_EXPORT_PUBLIC_KEY_OUTPUT_SIZE(
               PSA_KEY_TYPE_ML_KEM_KEY_PAIR, SAMPLE_BITS));
    printk("  Key pair size:   %u bytes (seed d || z)\n", (unsigned)PSA_EXPORT_KEY_OUTPUT_SIZE(
               PSA_KEY_TYPE_ML_KEM_KEY_PAIR, SAMPLE_BITS));
    printk("  Ciphertext size: %u bytes\n", (unsigned)PSA_ENCAPSULATE_CIPHERTEXT_SIZE(
               PSA_KEY_TYPE_ML_KEM_KEY_PAIR, SAMPLE_BITS, PSA_ALG_ML_KEM));
    printk("  Shared secret:   32 bytes\n\n");

    pqcp_bench_init();

    printk("--- Key Generation ---\n");
    psa_set_key_type(&attr, PSA_KEY_TYPE_ML_KEM_KEY_PAIR);
    psa_set_key_bits(&attr, SAMPLE_BITS);
    psa_set_key_algorithm(&attr, PSA_ALG_ML_KEM);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT);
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

    /* The shared secret becomes a new key; RAW_DATA + EXPORT lets the sample
     * print and compare it. A real application would use it for key
     * derivation (PSA_KEY_TYPE_DERIVE) and never export it. */
    psa_set_key_type(&secret_attr, PSA_KEY_TYPE_RAW_DATA);
    psa_set_key_usage_flags(&secret_attr, PSA_KEY_USAGE_EXPORT);

    printk("\n--- Encapsulation ---\n");
    t = pqcp_bench_start_timing();
    status = psa_encapsulate(key, PSA_ALG_ML_KEM, &secret_attr, &secret_enc,
                             ct, sizeof(ct), &ct_len);
    encaps_time = pqcp_bench_end_timing(t);
    if (status != PSA_SUCCESS ||
        psa_export_key(secret_enc, ss_enc, sizeof(ss_enc), &len) != PSA_SUCCESS) {
        return fail("Encapsulation", status);
    }
    printk("Encapsulation completed\n");
    print_hex("Ciphertext", ct, ct_len);
    print_hex("Shared secret (encap)", ss_enc, sizeof(ss_enc));

    printk("\n--- Decapsulation ---\n");
    t = pqcp_bench_start_timing();
    status = psa_decapsulate(key, PSA_ALG_ML_KEM, ct, ct_len, &secret_attr, &secret_dec);
    decaps_time = pqcp_bench_end_timing(t);
    if (status != PSA_SUCCESS ||
        psa_export_key(secret_dec, ss_dec, sizeof(ss_dec), &len) != PSA_SUCCESS) {
        return fail("Decapsulation", status);
    }
    printk("Decapsulation completed\n");
    print_hex("Shared secret (decap)", ss_dec, sizeof(ss_dec));

    printk("\n--- Verification ---\n");
    if (memcmp(ss_enc, ss_dec, sizeof(ss_enc)) != 0) {
        printk("FAILURE: Shared secrets do not match!\n");
        return -1;
    }
    printk("SUCCESS: Shared secrets match!\n");
    psa_destroy_key(secret_enc);
    psa_destroy_key(secret_dec);
    psa_destroy_key(key);

    printk("\n--- Summary (PSA API) ---\n");
    printk("Algorithm: ML-KEM-%d\n", SAMPLE_BITS);
    printk("KeyGen:    %llu cycles\n", keygen_time);
    printk("Encaps:    %llu cycles\n", encaps_time);
    printk("Decaps:    %llu cycles\n", decaps_time);

    printk("\n--- Structured Metrics ---\n");
    PQCP_LOG_CYCLES("psa", "keygen", "MLKEM", SAMPLE_BITS, keygen_time);
    PQCP_LOG_CYCLES("psa", "encaps", "MLKEM", SAMPLE_BITS, encaps_time);
    PQCP_LOG_CYCLES("psa", "decaps", "MLKEM", SAMPLE_BITS, decaps_time);

#if defined(CONFIG_PQCP_BENCH)
    {
        static const char *const ops[3] = { "keygen", "encaps", "decaps" };
        const pqcp_bench_config_t cfg = { .iterations = 1, .warmup = 0,
                                          .use_cycles = 1, .measure_stack = 1 };
        pqcp_bench_result_t r[3];

        if (pqcp_rng_init() == 0 && pqcp_bench_mlkem(SAMPLE_BITS, &cfg, r) == 0) {
            uint32_t stack = 0;
            for (int i = 0; i < 3; i++) {
                PQCP_LOG_CYCLES("primitive", ops[i], "MLKEM", SAMPLE_BITS, r[i].avg_cycles);
                PQCP_LOG_TIME_US("primitive", ops[i], "MLKEM", SAMPLE_BITS, r[i].avg_us);
                stack = MAX(stack, r[i].stack_used);
            }
            if (stack > 0) {
                PQCP_LOG_STACK("primitive", "total", "MLKEM", SAMPLE_BITS, stack);
            }
        }
    }
#endif
    PQCP_LOG_SIZE("primitive", "keygen", "MLKEM", SAMPLE_BITS, "pk_size", pk_len);
    PQCP_LOG_SIZE("primitive", "encaps", "MLKEM", SAMPLE_BITS, "ct_size", ct_len);
    PQCP_LOG_SIZE("primitive", "encaps", "MLKEM", SAMPLE_BITS, "ss_size", 32);
    PQCP_LOG_STATUS("primitive", "complete", "MLKEM", SAMPLE_BITS, 1);

    printk("\n========================================\n");
    printk("  Sample completed successfully!\n");
    printk("========================================\n");
    return 0;
}

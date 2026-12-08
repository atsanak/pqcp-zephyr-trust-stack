/*
 * SPDX-License-Identifier: MIT
 *
 * PQCP Streaming Hash ML-DSA Sample
 *
 * Signs a message that never sits in RAM in one piece, through the PSA
 * Crypto API only: the message is streamed into psa_hash_update() chunk by
 * chunk, and the digest is signed with HashML-DSA
 * (PSA_ALG_HASH_ML_DSA(PSA_ALG_SHA_256)) through psa_sign_hash(). Verifying
 * streams the message again and calls psa_verify_hash(). This is the PSA
 * way to sign large data with ML-DSA on a constrained device.
 */

#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>
#include <psa/crypto.h>
#include <pqcp_zephyr/bench.h>
#include <string.h>

#define TOTAL_MESSAGE_SIZE 4096
#define CHUNK_SIZE 128
#define SAMPLE_LEVEL 65
#define SAMPLE_BITS 192
#define SIGN_ALG PSA_ALG_HASH_ML_DSA(PSA_ALG_SHA_256)

/* Deterministic message pattern, regenerated chunk by chunk. */
static void generate_chunk(uint8_t *buf, size_t offset, size_t len, bool corrupt)
{
    for (size_t i = 0; i < len; i++) {
        buf[i] = (uint8_t)((offset + i) * 7 + 13);
    }
    if (corrupt && offset == 0 && len > 0) {
        buf[0] ^= 0x01;
    }
}

/* Stream the message through SHA-256 without holding it in memory. */
static psa_status_t stream_digest(uint8_t digest[32], bool corrupt, bool verbose)
{
    psa_hash_operation_t op = PSA_HASH_OPERATION_INIT;
    static uint8_t chunk[CHUNK_SIZE];
    size_t len = 0;
    psa_status_t status = psa_hash_setup(&op, PSA_ALG_SHA_256);

    for (size_t off = 0; status == PSA_SUCCESS && off < TOTAL_MESSAGE_SIZE;
         off += CHUNK_SIZE) {
        size_t n = MIN((size_t)CHUNK_SIZE, (size_t)(TOTAL_MESSAGE_SIZE - off));

        generate_chunk(chunk, off, n, corrupt);
        status = psa_hash_update(&op, chunk, n);
        if (verbose && ((off / CHUNK_SIZE) + 1) % 8 == 0) {
            printk("  Processed %d/%d bytes (%d chunks)\n", (int)(off + n),
                   TOTAL_MESSAGE_SIZE, (int)((off / CHUNK_SIZE) + 1));
        }
    }
    if (status == PSA_SUCCESS) {
        status = psa_hash_finish(&op, digest, 32, &len);
    } else {
        psa_hash_abort(&op);
    }
    return status;
}

int main(void)
{
    static uint8_t sig[PSA_SIGNATURE_MAX_SIZE];
    uint8_t digest[32];
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t key = 0;
    size_t sig_len = 0;
    psa_status_t status;
    int64_t t, sign_ms, verify_ms;

    printk("\n========================================\n");
    printk("  PQCP Streaming Hash ML-DSA Sample\n");
    printk("========================================\n\n");

    status = psa_crypto_init();
    if (status != PSA_SUCCESS) {
        printk("ERROR: psa_crypto_init failed: %d\n", (int)status);
        return -1;
    }

    printk("Algorithm:    HashML-DSA-%d with SHA-256 (PSA API)\n", SAMPLE_LEVEL);
    printk("Message size: %d bytes\n", TOTAL_MESSAGE_SIZE);
    printk("Chunk size:   %d bytes\n", CHUNK_SIZE);
    printk("Chunks:       %d\n\n", TOTAL_MESSAGE_SIZE / CHUNK_SIZE);

    psa_set_key_type(&attr, PSA_KEY_TYPE_ML_DSA_KEY_PAIR);
    psa_set_key_bits(&attr, SAMPLE_BITS);
    psa_set_key_algorithm(&attr, SIGN_ALG);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_VERIFY_HASH);
    status = psa_generate_key(&attr, &key);
    if (status != PSA_SUCCESS) {
        printk("ERROR: Key generation failed: %d\n", (int)status);
        return -1;
    }
    printk("Key pair generated\n\n");

    printk("--- Streaming Sign ---\n");
    t = k_uptime_get();
    status = stream_digest(digest, false, true);
    if (status == PSA_SUCCESS) {
        status = psa_sign_hash(key, SIGN_ALG, digest, sizeof(digest), sig, sizeof(sig),
                               &sig_len);
    }
    sign_ms = k_uptime_get() - t;
    if (status != PSA_SUCCESS) {
        printk("FAIL: Streaming sign failed: %d\n", (int)status);
        return -1;
    }
    printk("PASS: Signature created (%d bytes)\n\n", (int)sig_len);

    printk("--- Streaming Verify ---\n");
    t = k_uptime_get();
    status = stream_digest(digest, false, false);
    if (status == PSA_SUCCESS) {
        status = psa_verify_hash(key, SIGN_ALG, digest, sizeof(digest), sig, sig_len);
    }
    verify_ms = k_uptime_get() - t;
    if (status != PSA_SUCCESS) {
        printk("FAIL: Streaming verification failed: %d\n", (int)status);
        return -1;
    }
    printk("PASS: Streaming verification successful!\n\n");

    printk("--- Corrupted Message Test ---\n");
    status = stream_digest(digest, true, false);
    if (status == PSA_SUCCESS) {
        status = psa_verify_hash(key, SIGN_ALG, digest, sizeof(digest), sig, sig_len);
    }
    if (status != PSA_ERROR_INVALID_SIGNATURE) {
        printk("FAIL: Corrupted message not rejected (status=%d)\n", (int)status);
        return -1;
    }
    printk("PASS: Corrupted message correctly rejected!\n");
    psa_destroy_key(key);

    printk("\n========================================\n");
    printk("  Summary\n");
    printk("========================================\n");
    printk("Message size: %d bytes\n", TOTAL_MESSAGE_SIZE);
    printk("Chunk size:   %d bytes\n", CHUNK_SIZE);
    printk("Sign time:    %u ms\n", (unsigned int)sign_ms);
    printk("Verify time:  %u ms\n", (unsigned int)verify_ms);

    printk("\n--- Structured Metrics ---\n");
    PQCP_LOG_TIME_MS("primitive", "sign_stream", "MLDSA", SAMPLE_LEVEL, (uint32_t)sign_ms);
    PQCP_LOG_TIME_MS("primitive", "verify_stream", "MLDSA", SAMPLE_LEVEL,
                     (uint32_t)verify_ms);
    PQCP_LOG_SIZE("primitive", "sign_stream", "MLDSA", SAMPLE_LEVEL, "msg_size",
                  TOTAL_MESSAGE_SIZE);
    PQCP_LOG_SIZE("primitive", "sign_stream", "MLDSA", SAMPLE_LEVEL, "chunk_size",
                  CHUNK_SIZE);
    PQCP_LOG_SIZE("primitive", "sign_stream", "MLDSA", SAMPLE_LEVEL, "sig_size", sig_len);
    PQCP_LOG_STATUS("primitive", "stream_complete", "MLDSA", SAMPLE_LEVEL, 1);
    printk("\nSample completed successfully!\n");
    return 0;
}

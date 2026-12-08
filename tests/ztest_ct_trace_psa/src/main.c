/*
 * SPDX-License-Identifier: MIT
 *
 * Workload for the relational leakage test of ML-KEM-768 decapsulation
 * through the PSA Crypto API.
 *
 * Same relation and markers as tests/ztest_ct_trace, but each traced region
 * is one psa_decapsulate() call: PSA core entry, key-slot lookup, policy
 * check, driver dispatch, seed expansion (the PQCP driver stores only d || z
 * and re-derives the decapsulation key), decapsulation, wipe, and import of
 * the shared secret as a new key. For a fixed key every ciphertext (valid
 * or corrupted) must leave an identical trace on every observed channel.
 *
 * PQCP_CT_SK prints the secret parts of the expanded decapsulation key
 * (dk_pke and z), which exist only on the driver's stack during a region,
 * so the residue analysis can check the driver wipes them. Run without the plugin this is a plain smoke test.
 */

#include <stdint.h>
#include <string.h>

#include <zephyr/irq.h>
#include <zephyr/sys/printk.h>
#include <zephyr/ztest.h>

#include <psa/crypto.h>
#include <pqcp_mlkem_psa_driver.h>

#define CT_TRACE_KEYS 8U
#define CT_TRACE_CTS 6U /* 1 valid + 5 corrupted ciphertexts per key */
#define CT_BITS 768U
#define CT_SK_SIZE 2400U
#define CT_PK_SIZE 1184U
#define CT_CT_SIZE 1088U

/* The driver's own mlkem-native build (low_level_driver), used outside the
 * traced regions to print the expanded key for the residue analysis. */
int pqcp_psa_mlkem768_keypair_derand(uint8_t *pk, uint8_t *sk, const uint8_t *coins);

static uint8_t seed[64];
static uint8_t expanded_pk[CT_PK_SIZE];
static uint8_t expanded_sk[CT_SK_SIZE];
static uint8_t valid_ct[CT_CT_SIZE];
static uint8_t work_ct[CT_CT_SIZE];
static uint8_t shared_secret[32];
static uint32_t ss_digest = 0x811c9dc5U;

#if defined(CONFIG_LTO) && defined(__GNUC__) && !defined(__clang__)
#define CT_TRACE_MARKER __attribute__((noipa))
#else
#define CT_TRACE_MARKER __attribute__((noinline))
#endif

CT_TRACE_MARKER void pqcp_ct_region_begin(uint32_t label)
{
	__asm__ volatile("" : : "r"(label) : "memory");
}

CT_TRACE_MARKER void pqcp_ct_region_end(uint32_t label)
{
	__asm__ volatile("" : : "r"(label) : "memory");
}

static void digest_secret(void)
{
	for (size_t i = 0U; i < sizeof(shared_secret); ++i) {
		ss_digest ^= shared_secret[i];
		ss_digest += (ss_digest << 1) + (ss_digest << 4) +
			     (ss_digest << 7) + (ss_digest << 8) +
			     (ss_digest << 24);
	}
}

static psa_key_id_t secret_key_id;
static psa_key_id_t secret_out;
static psa_key_attributes_t secret_attr;

static void run_region(uint32_t label)
{
	const unsigned int irq = irq_lock();
	psa_status_t status;

	pqcp_ct_region_begin(label);
	status = psa_decapsulate(secret_key_id, PSA_ALG_ML_KEM, work_ct, sizeof(work_ct),
				 &secret_attr, &secret_out);
	pqcp_ct_region_end(label);
	irq_unlock(irq);
	zassert_equal(status, PSA_SUCCESS, "psa_decapsulate: %d", status);
}

ZTEST(pqcp_ct_trace_psa, test_psa_decap_relational_trace_regions)
{
	psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
	size_t len = 0;

	zassert_equal(psa_crypto_init(), PSA_SUCCESS);
	secret_attr = psa_key_attributes_init();
	psa_set_key_type(&secret_attr, PSA_KEY_TYPE_RAW_DATA);
	psa_set_key_usage_flags(&secret_attr, PSA_KEY_USAGE_EXPORT);
	psa_set_key_type(&attr, PSA_KEY_TYPE_ML_KEM_KEY_PAIR);
	psa_set_key_bits(&attr, CT_BITS);
	psa_set_key_algorithm(&attr, PSA_ALG_ML_KEM);
	psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT);

	for (uint32_t key = 0U; key < CT_TRACE_KEYS; ++key) {
		uint8_t coins[32];
		psa_key_id_t enc_out = 0;
		size_t ct_len = 0;

		memset(seed, 0, sizeof(seed));
		memcpy(seed, "PQCP-CT-TRACE-PSA", 17U);
		/* d (bytes 0..31) and z (32..63) both differ per key. */
		seed[20] = (uint8_t)key;
		seed[21] = (uint8_t)(key * 37U + 11U);
		seed[40] = (uint8_t)(key * 91U + 5U);
		seed[41] = (uint8_t)(key ^ 0x5AU);
		zassert_equal(psa_import_key(&attr, seed, sizeof(seed), &secret_key_id),
			      PSA_SUCCESS);

		zassert_equal(pqcp_psa_mlkem768_keypair_derand(expanded_pk, expanded_sk, seed), 0);
		/* Only the secret parts of dk: dk_pke (s-hat, bytes 0..1151) and
		 * the implicit-rejection key z (last 32 bytes). The embedded ek and
		 * H(ek) are public and legitimately stay in memory. */
		printk("PQCP_CT_SK key=%u ", (unsigned int)key);
		for (size_t i = 0U; i < 1152U; ++i) {
			printk("%02x", expanded_sk[i]);
		}
		for (size_t i = CT_SK_SIZE - 32U; i < CT_SK_SIZE; ++i) {
			printk("%02x", expanded_sk[i]);
		}
		printk("\n");
		memset(expanded_sk, 0, sizeof(expanded_sk));

		memset(coins, (int)(0xA5U ^ key), sizeof(coins));
		pqcp_mlkem_psa_test_set_coins(coins, sizeof(coins));
		zassert_equal(psa_encapsulate(secret_key_id, PSA_ALG_ML_KEM, &secret_attr,
					      &enc_out, valid_ct, sizeof(valid_ct), &ct_len),
			      PSA_SUCCESS);
		psa_destroy_key(enc_out);

		for (uint32_t c = 0U; c < CT_TRACE_CTS; ++c) {
			memcpy(work_ct, valid_ct, sizeof(work_ct));
			if (c > 0U) {
				work_ct[(c * 197U) % sizeof(work_ct)] ^= (uint8_t)(0x11U * c);
				work_ct[sizeof(work_ct) - c] ^= 0x5AU;
			}
			run_region((key << 8) | c);
			zassert_equal(psa_export_key(secret_out, shared_secret,
						     sizeof(shared_secret), &len), PSA_SUCCESS);
			psa_destroy_key(secret_out);
			digest_secret();
			printk("PQCP_CT_SS label=%u ", (unsigned int)((key << 8) | c));
			for (size_t i = 0U; i < sizeof(shared_secret); ++i) {
				printk("%02x", shared_secret[i]);
			}
			printk("\n");
		}
		zassert_equal(psa_destroy_key(secret_key_id), PSA_SUCCESS);
	}
	printk("PQCP_CT_SSDIGEST 0x%08x\n", ss_digest);
	printk("PQCP_CT_TRACE_APP alg=MLKEM-768-PSA keys=%u regions=%u\n",
	       CT_TRACE_KEYS, CT_TRACE_KEYS * CT_TRACE_CTS);
}

ZTEST_SUITE(pqcp_ct_trace_psa, NULL, NULL, NULL, NULL, NULL);

/*
 * SPDX-License-Identifier: MIT
 *
 * Observation workload for the emulated fault campaign on the PSA path
 * (scripts/run_fault_campaign.py --app tests/ztest_fault_oracle_psa).
 *
 * Same seven scenarios and observation format as tests/ztest_fault_oracle,
 * but every operation goes through the PSA Crypto API: psa_decapsulate()
 * (PSA core, key slot, policy, dispatch, PQCP ML-KEM driver) and
 * psa_verify_message() with PSA_ALG_DETERMINISTIC_ML_DSA (PQCP ML-DSA
 * driver). The campaign faults the PSA core and driver wrapper functions to
 * see whether the extra layer opens a bypass. rc is the psa_status_t.
 */

#include <stdint.h>
#include <string.h>

#include <zephyr/sys/printk.h>
#include <zephyr/ztest.h>

#include <psa/crypto.h>
#include <pqcp_mlkem_psa_driver.h>

static uint8_t kem_ct[1088];
static uint8_t kem_bad[1088];
static uint8_t kem_out[32];
static uint8_t dsa_sig[3309];
static uint8_t dsa_bad[3309];

static const uint8_t message[32] = "PQCP fault campaign message #001";
static const uint8_t other_message[32] = "PQCP fault campaign message #002";

static psa_key_id_t kem_key;
static psa_key_id_t dsa_key;
static psa_key_attributes_t secret_attr;

__attribute__((noinline)) void pqcp_fault_arm(uint32_t scenario)
{
	__asm__ volatile("" : : "r"(scenario) : "memory");
}

/* Arguments are reloaded from volatile globals, as in the direct oracle. */
static const uint8_t *volatile a_ct;
static const uint8_t *volatile a_msg;
static const uint8_t *volatile a_sig;

static int decap(const uint8_t *ct)
{
	psa_key_id_t out = 0;
	size_t len = 0;
	psa_status_t st;

	a_ct = ct;
	memset(kem_out, 0, sizeof(kem_out));
	st = psa_decapsulate(kem_key, PSA_ALG_ML_KEM, a_ct, sizeof(kem_ct), &secret_attr,
			     &out);
	if (st == PSA_SUCCESS) {
		(void)psa_export_key(out, kem_out, sizeof(kem_out), &len);
		psa_destroy_key(out);
	}
	return (int)st;
}

static int verify(const uint8_t *msg, const uint8_t *sig)
{
	a_msg = msg;
	a_sig = sig;
	return (int)psa_verify_message(dsa_key, PSA_ALG_DETERMINISTIC_ML_DSA, a_msg,
				       sizeof(message), a_sig, sizeof(dsa_sig));
}

static void obs(const char *name, int rc, const uint8_t *out, size_t len)
{
	printk("PQCP_FAULT_OBS name=%s rc=%d out=", name, rc);
	for (size_t i = 0U; i < len; ++i) {
		printk("%02x", out[i]);
	}
	printk("\n");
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
	zassert_equal(psa_import_key(&a, data, len, &id), PSA_SUCCESS);
	return id;
}

ZTEST(pqcp_fault_oracle_psa, test_observations)
{
	uint8_t seed64[64];
	uint8_t seed32[32];
	uint8_t coins[32];
	uint8_t none[1] = { 0 };
	psa_key_id_t enc_out = 0;
	size_t len = 0;
	int rc;

	zassert_equal(psa_crypto_init(), PSA_SUCCESS);
	memset(seed64, 0x5A, sizeof(seed64));
	memset(seed32, 0xA5, sizeof(seed32));
	memset(coins, 0x3C, sizeof(coins));
	secret_attr = psa_key_attributes_init();
	psa_set_key_type(&secret_attr, PSA_KEY_TYPE_RAW_DATA);
	psa_set_key_usage_flags(&secret_attr, PSA_KEY_USAGE_EXPORT);

	/* ML-KEM-768 */
	kem_key = import(PSA_KEY_TYPE_ML_KEM_KEY_PAIR, 768, PSA_ALG_ML_KEM,
			 PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT, seed64, 64);
	pqcp_mlkem_psa_test_set_coins(coins, sizeof(coins));
	zassert_equal(psa_encapsulate(kem_key, PSA_ALG_ML_KEM, &secret_attr, &enc_out,
				      kem_ct, sizeof(kem_ct), &len), PSA_SUCCESS);
	psa_destroy_key(enc_out);

	pqcp_fault_arm(1U);
	rc = decap(kem_ct);
	obs("KEM_VALID", rc, kem_out, sizeof(kem_out));

	pqcp_fault_arm(2U);
	memcpy(kem_bad, kem_ct, sizeof(kem_bad));
	kem_bad[7] ^= 0x81U;
	rc = decap(kem_bad);
	obs("KEM_CORRUPT1", rc, kem_out, sizeof(kem_out));

	pqcp_fault_arm(3U);
	memcpy(kem_bad, kem_ct, sizeof(kem_bad));
	kem_bad[sizeof(kem_bad) - 5U] ^= 0x42U;
	rc = decap(kem_bad);
	obs("KEM_CORRUPT2", rc, kem_out, sizeof(kem_out));

	/* ML-DSA-65, deterministic so the golden run is reproducible */
	dsa_key = import(PSA_KEY_TYPE_ML_DSA_KEY_PAIR, 192, PSA_ALG_DETERMINISTIC_ML_DSA,
			 PSA_KEY_USAGE_SIGN_MESSAGE | PSA_KEY_USAGE_VERIFY_MESSAGE, seed32, 32);
	zassert_equal(psa_sign_message(dsa_key, PSA_ALG_DETERMINISTIC_ML_DSA, message,
				       sizeof(message), dsa_sig, sizeof(dsa_sig), &len),
		      PSA_SUCCESS);

	pqcp_fault_arm(4U);
	rc = verify(message, dsa_sig);
	obs("DSA_VALID", rc, none, 0U);

	pqcp_fault_arm(5U);
	memcpy(dsa_bad, dsa_sig, sizeof(dsa_bad));
	dsa_bad[11] ^= 0x01U;
	rc = verify(message, dsa_bad);
	obs("DSA_BADSIG1", rc, none, 0U);

	pqcp_fault_arm(6U);
	memcpy(dsa_bad, dsa_sig, sizeof(dsa_bad));
	dsa_bad[sizeof(dsa_bad) - 40U] ^= 0x80U;
	rc = verify(message, dsa_bad);
	obs("DSA_BADSIG2", rc, none, 0U);

	pqcp_fault_arm(7U);
	rc = verify(other_message, dsa_sig);
	obs("DSA_BADMSG", rc, none, 0U);

	printk("PQCP_FAULT_DONE\n");
}

ZTEST_SUITE(pqcp_fault_oracle_psa, NULL, NULL, NULL, NULL, NULL);

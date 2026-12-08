/*
 * SPDX-License-Identifier: MIT
 *
 * The runtime's PSA key store, backed by the PQCP PSA drivers: every key
 * operation below reaches ML-KEM and ML-DSA through psa_* calls.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/ztest.h>

#include <pqcp_zephyr/runtime_key_store.h>

#define KEY_BASE UINT32_C(0x00010000)
#define KEY_COUNT 16U

static struct pqcp_runtime_key_store store;
static struct pqcp_runtime_psa_context context;
static uint32_t bitmap[1];

static void *setup(void)
{
	return NULL;
}

static void before(void *fixture)
{
	ARG_UNUSED(fixture);
	/* Volatile PSA keys were opted into, so the provider is usable. */
	zassert_ok(pqcp_runtime_psa_provider_probe());
	zassert_equal(pqcp_runtime_psa_provider_destroy(KEY_BASE + 99U),
		      -ENOENT);
	zassert_ok(pqcp_runtime_psa_store_init(
		&store, &context, KEY_BASE, KEY_COUNT,
		bitmap, ARRAY_SIZE(bitmap)));
	zassert_true(pqcp_runtime_psa_persistence_available(&store));
}

static struct pqcp_runtime_key_request req(
	enum pqcp_runtime_key_family family, uint32_t level, uint32_t usage)
{
	struct pqcp_runtime_key_request r = {
		.family = family,
		.level = level,
		.usage = usage | PQCP_RUNTIME_USAGE_DESTROY,
		.now_ms = 1000U,
		.expires_at_ms = 0U,
		.owner = "psa-test",
		.label = "psa-drivers",
		.persistent = true,
		.exportable_public = true,
	};
	return r;
}

ZTEST(runtime_psa_drivers, test_mldsa_sign_verify)
{
	struct pqcp_runtime_key_request kr = req(
		PQCP_RUNTIME_KEY_MLDSA_KEYPAIR, 65U,
		PQCP_RUNTIME_USAGE_SIGN | PQCP_RUNTIME_USAGE_VERIFY |
		PQCP_RUNTIME_USAGE_EXPORT_PUBLIC);
	struct pqcp_runtime_key_handle key;
	static uint8_t pk[PQCP_MLDSA_PK_SIZE_MAX];
	static uint8_t sig[PQCP_MLDSA_SIG_SIZE_MAX];
	const uint8_t msg[] = "runtime through psa_sign_message";
	const uint8_t ctx[] = "ctx";
	size_t pk_len = 0U;
	size_t sig_len = 0U;

	zassert_ok(pqcp_runtime_key_store_generate(&store, &kr, &key));
	zassert_ok(pqcp_runtime_key_store_export_public(
		&store, &key, pk, sizeof(pk), &pk_len));
	zassert_equal(pk_len, pqcp_mldsa_pk_size(PQCP_MLDSA_65));
	zassert_ok(pqcp_runtime_key_store_sign(
		&store, &key, msg, sizeof(msg), NULL, 0U,
		sig, sizeof(sig), &sig_len));
	zassert_equal(sig_len, pqcp_mldsa_sig_size(PQCP_MLDSA_65));
	zassert_ok(pqcp_runtime_key_store_verify(
		&store, &key, msg, sizeof(msg), NULL, 0U, sig, sig_len));
	sig[7] ^= 1U;
	zassert_equal(pqcp_runtime_key_store_verify(
		&store, &key, msg, sizeof(msg), NULL, 0U, sig, sig_len),
		-EBADMSG);
	/* PSA_ALG_ML_DSA has no context string: fail closed. */
	zassert_equal(pqcp_runtime_key_store_sign(
		&store, &key, msg, sizeof(msg), ctx, sizeof(ctx),
		sig, sizeof(sig), &sig_len), -ENOTSUP);

	/* The exported public key verifies a fresh signature. */
	struct pqcp_runtime_key_request pr = req(
		PQCP_RUNTIME_KEY_MLDSA_PUBLIC, 65U,
		PQCP_RUNTIME_USAGE_VERIFY);
	struct pqcp_runtime_key_handle pub;

	zassert_ok(pqcp_runtime_key_store_sign(
		&store, &key, msg, sizeof(msg), NULL, 0U,
		sig, sizeof(sig), &sig_len));
	zassert_ok(pqcp_runtime_key_store_create(
		&store, &pr, pk, pk_len, NULL, 0U, &pub));
	zassert_ok(pqcp_runtime_key_store_verify(
		&store, &pub, msg, sizeof(msg), NULL, 0U, sig, sig_len));
	zassert_ok(pqcp_runtime_key_store_destroy(&store, &pub));
	zassert_ok(pqcp_runtime_key_store_destroy(&store, &key));
	zassert_ok(pqcp_runtime_key_store_audit(&store));
}

ZTEST(runtime_psa_drivers, test_mlkem_secret_to_aead)
{
	struct pqcp_runtime_key_request kr = req(
		PQCP_RUNTIME_KEY_MLKEM_KEYPAIR, 768U,
		PQCP_RUNTIME_USAGE_DECAPSULATE |
		PQCP_RUNTIME_USAGE_EXPORT_PUBLIC);
	struct pqcp_runtime_key_request pr = req(
		PQCP_RUNTIME_KEY_MLKEM_PUBLIC, 768U,
		PQCP_RUNTIME_USAGE_ENCAPSULATE);
	struct pqcp_runtime_key_request sr = req(
		PQCP_RUNTIME_KEY_SHARED_SECRET, 0U,
		PQCP_RUNTIME_USAGE_DERIVE);
	struct pqcp_runtime_key_request ar = req(
		PQCP_RUNTIME_KEY_AEAD, 0U,
		PQCP_RUNTIME_USAGE_ENCRYPT | PQCP_RUNTIME_USAGE_DECRYPT);
	struct pqcp_runtime_key_handle kp, pub, ss_a, ss_b, aead_a, aead_b;
	static uint8_t pk[PQCP_MLKEM_PK_SIZE_MAX];
	static uint8_t ct[PQCP_MLKEM_CT_SIZE_MAX];
	const uint8_t salt[] = "salt";
	const uint8_t info[] = "pqcp runtime psa";
	const uint8_t nonce[PQCP_RUNTIME_AEAD_NONCE_BYTES] = { 1 };
	const uint8_t plain[] = "sealed by one side, opened by the other";
	uint8_t sealed[sizeof(plain) + PQCP_RUNTIME_AEAD_TAG_BYTES];
	uint8_t opened[sizeof(plain)];
	size_t pk_len = 0U, ct_len = 0U, n = 0U, m = 0U;

	zassert_ok(pqcp_runtime_key_store_generate(&store, &kr, &kp));
	zassert_ok(pqcp_runtime_key_store_export_public(
		&store, &kp, pk, sizeof(pk), &pk_len));
	zassert_equal(pk_len, pqcp_mlkem_pk_size(PQCP_MLKEM_768));
	zassert_ok(pqcp_runtime_key_store_create(
		&store, &pr, pk, pk_len, NULL, 0U, &pub));

	/* Sender: psa_encapsulate to the imported public key. */
	zassert_ok(pqcp_runtime_key_store_encapsulate(
		&store, &pub, &sr, ct, sizeof(ct), &ct_len, &ss_a));
	zassert_equal(ct_len, pqcp_mlkem_ct_size(PQCP_MLKEM_768));
	/* Receiver: psa_decapsulate with the key pair. */
	zassert_ok(pqcp_runtime_key_store_decapsulate(
		&store, &kp, ct, ct_len, &sr, &ss_b));

	/* Both sides derive an AES-GCM key with HKDF and talk. */
	zassert_ok(pqcp_runtime_key_store_derive(
		&store, &ss_a, salt, sizeof(salt), info, sizeof(info),
		&ar, &aead_a));
	zassert_ok(pqcp_runtime_key_store_derive(
		&store, &ss_b, salt, sizeof(salt), info, sizeof(info),
		&ar, &aead_b));
	zassert_ok(pqcp_runtime_key_store_aead_encrypt(
		&store, &aead_a, nonce, sizeof(nonce), NULL, 0U,
		plain, sizeof(plain), sealed, sizeof(sealed), &n));
	zassert_ok(pqcp_runtime_key_store_aead_decrypt(
		&store, &aead_b, nonce, sizeof(nonce), NULL, 0U,
		sealed, n, opened, sizeof(opened), &m));
	zassert_equal(m, sizeof(plain));
	zassert_mem_equal(opened, plain, sizeof(plain));

	/* A corrupted ciphertext gives a different secret (implicit
	 * rejection), so the receiver cannot open the message.
	 */
	struct pqcp_runtime_key_handle ss_c, aead_c;

	ct[3] ^= 1U;
	zassert_ok(pqcp_runtime_key_store_decapsulate(
		&store, &kp, ct, ct_len, &sr, &ss_c));
	zassert_ok(pqcp_runtime_key_store_derive(
		&store, &ss_c, salt, sizeof(salt), info, sizeof(info),
		&ar, &aead_c));
	zassert_not_ok(pqcp_runtime_key_store_aead_decrypt(
		&store, &aead_c, nonce, sizeof(nonce), NULL, 0U,
		sealed, n, opened, sizeof(opened), &m));

	/* The secret key never leaves PSA. */
	zassert_not_ok(pqcp_runtime_key_store_export_public(
		&store, &ss_a, pk, sizeof(pk), &pk_len));
}

ZTEST_SUITE(runtime_psa_drivers, NULL, setup, before, NULL, NULL);

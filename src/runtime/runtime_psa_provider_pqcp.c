/*
 * SPDX-License-Identifier: MIT
 *
 * PSA provider for the runtime's persistent key store, backed by the
 * PQCP ML-KEM and ML-DSA PSA drivers.
 *
 * Every operation goes through the PSA Crypto API (psa_generate_key,
 * psa_sign_message, psa_encapsulate, psa_key_derivation_*, psa_aead_*), so
 * private keys never leave the PSA key store and the runtime never calls
 * the module's backend API.
 *
 * With CONFIG_MBEDTLS_PSA_CRYPTO_STORAGE_C the runtime key id is used as
 * the PSA persistent key id. Without PSA storage, keys live in PSA volatile
 * slots for the life of the boot; that mode must be opted into with
 * CONFIG_PQCP_RUNTIME_PSA_PROVIDER_ALLOW_VOLATILE, otherwise probe() fails
 * closed with -ENOTSUP.
 *
 * Gaps in the PSA API that this provider reports as -ENOTSUP:
 * - ML-DSA context strings (PSA_ALG_ML_DSA signs with an empty context).
 * - Importing an expanded ML-KEM/ML-DSA private key (PSA key pairs are
 *   imported as seeds: 64 bytes for ML-KEM, 32 bytes for ML-DSA).
 * - HMAC with an AES key (PSA keys carry one type).
 */

#include <errno.h>
#include <string.h>

#include <psa/crypto.h>

#include <pqcp_zephyr/psa_pqc_ids.h>
#include <pqcp_zephyr/runtime_key_store.h>

#include "runtime_internal.h"

#define PROVIDER_SLOTS CONFIG_PQCP_RUNTIME_PSA_PROVIDER_SLOTS
#define MLKEM_SEED_BYTES 64U
#define MLDSA_SEED_BYTES 32U

#if defined(CONFIG_MBEDTLS_PSA_CRYPTO_STORAGE_C)
#define PROVIDER_PERSISTENT 1
#else
#define PROVIDER_PERSISTENT 0
#endif

struct provider_slot {
	uint32_t runtime_id;
	psa_key_id_t psa_id;
	bool active;
};

static struct provider_slot slots[PROVIDER_SLOTS];

static int status_to_errno(psa_status_t status)
{
	switch (status) {
	case PSA_SUCCESS:
		return 0;
	case PSA_ERROR_NOT_SUPPORTED:
		return -ENOTSUP;
	case PSA_ERROR_INVALID_ARGUMENT:
		return -EINVAL;
	case PSA_ERROR_INVALID_SIGNATURE:
		return -EBADMSG;
	case PSA_ERROR_BUFFER_TOO_SMALL:
		return -ENOSPC;
	case PSA_ERROR_INSUFFICIENT_MEMORY:
		return -ENOMEM;
	case PSA_ERROR_NOT_PERMITTED:
		return -EACCES;
	case PSA_ERROR_INVALID_HANDLE:
	case PSA_ERROR_DOES_NOT_EXIST:
		return -ENOENT;
	case PSA_ERROR_ALREADY_EXISTS:
		return -EEXIST;
	default:
		return -EIO;
	}
}

static struct provider_slot *slot_find(uint32_t runtime_id)
{
	for (size_t i = 0U; i < ARRAY_SIZE(slots); ++i) {
		if (slots[i].active && slots[i].runtime_id == runtime_id) {
			return &slots[i];
		}
	}
	return NULL;
}

static int slot_add(uint32_t runtime_id, psa_key_id_t psa_id)
{
	for (size_t i = 0U; i < ARRAY_SIZE(slots); ++i) {
		if (!slots[i].active) {
			slots[i].runtime_id = runtime_id;
			slots[i].psa_id = psa_id;
			slots[i].active = true;
			return 0;
		}
	}
	return -ENOSPC;
}

static int lookup(uint32_t runtime_id, psa_key_id_t *psa_id)
{
	const struct provider_slot *slot = slot_find(runtime_id);

	if (slot == NULL) {
		return -ENOENT;
	}
	*psa_id = slot->psa_id;
	return 0;
}

static psa_key_usage_t psa_usage(uint32_t usage)
{
	psa_key_usage_t out = 0U;

	if (usage & PQCP_RUNTIME_USAGE_ENCAPSULATE) {
		out |= PSA_KEY_USAGE_ENCRYPT;
	}
	if (usage & PQCP_RUNTIME_USAGE_DECAPSULATE) {
		out |= PSA_KEY_USAGE_DECRYPT;
	}
	if (usage & PQCP_RUNTIME_USAGE_SIGN) {
		out |= PSA_KEY_USAGE_SIGN_MESSAGE;
	}
	if (usage & PQCP_RUNTIME_USAGE_VERIFY) {
		out |= PSA_KEY_USAGE_VERIFY_MESSAGE;
	}
	if (usage & PQCP_RUNTIME_USAGE_DERIVE) {
		out |= PSA_KEY_USAGE_DERIVE;
	}
	if (usage & PQCP_RUNTIME_USAGE_ENCRYPT) {
		out |= PSA_KEY_USAGE_ENCRYPT;
	}
	if (usage & PQCP_RUNTIME_USAGE_DECRYPT) {
		out |= PSA_KEY_USAGE_DECRYPT;
	}
	return out;
}

static size_t mldsa_bits(uint32_t level)
{
	switch (level) {
	case 44U:
		return 128U;
	case 65U:
		return 192U;
	case 87U:
		return 256U;
	default:
		return 0U;
	}
}

static size_t mlkem_bits(uint32_t level)
{
	return (level == 512U || level == 768U || level == 1024U) ?
		(size_t)level : 0U;
}

/* Fill type, bits, algorithm and usage for a runtime key request. */
static int set_attributes(psa_key_attributes_t *attributes,
			  uint32_t runtime_id,
			  const struct pqcp_runtime_key_request *request)
{
	psa_key_usage_t usage = psa_usage(request->usage);
	size_t bits;

	switch (request->family) {
	case PQCP_RUNTIME_KEY_MLKEM_KEYPAIR:
	case PQCP_RUNTIME_KEY_MLKEM_PUBLIC:
		bits = mlkem_bits(request->level);
		psa_set_key_type(attributes,
				 request->family ==
					 PQCP_RUNTIME_KEY_MLKEM_KEYPAIR ?
				 PSA_KEY_TYPE_ML_KEM_KEY_PAIR :
				 PSA_KEY_TYPE_ML_KEM_PUBLIC_KEY);
		psa_set_key_algorithm(attributes, PSA_ALG_ML_KEM);
		break;
	case PQCP_RUNTIME_KEY_MLDSA_KEYPAIR:
	case PQCP_RUNTIME_KEY_MLDSA_PUBLIC:
		bits = mldsa_bits(request->level);
		psa_set_key_type(attributes,
				 request->family ==
					 PQCP_RUNTIME_KEY_MLDSA_KEYPAIR ?
				 PSA_KEY_TYPE_ML_DSA_KEY_PAIR :
				 PSA_KEY_TYPE_ML_DSA_PUBLIC_KEY);
		psa_set_key_algorithm(attributes, PSA_ALG_ML_DSA);
		if (request->family == PQCP_RUNTIME_KEY_MLDSA_KEYPAIR &&
		    (usage & PSA_KEY_USAGE_SIGN_MESSAGE) != 0U) {
			usage |= PSA_KEY_USAGE_VERIFY_MESSAGE;
		}
		break;
	case PQCP_RUNTIME_KEY_SHARED_SECRET:
		bits = PQCP_RUNTIME_AEAD_KEY_BYTES * 8U;
		psa_set_key_type(attributes, PSA_KEY_TYPE_DERIVE);
		psa_set_key_algorithm(attributes,
				      PSA_ALG_HKDF(PSA_ALG_SHA_256));
		usage |= PSA_KEY_USAGE_DERIVE;
		break;
	case PQCP_RUNTIME_KEY_AEAD:
		bits = PQCP_RUNTIME_AEAD_KEY_BYTES * 8U;
		psa_set_key_type(attributes, PSA_KEY_TYPE_AES);
		psa_set_key_algorithm(attributes, PSA_ALG_GCM);
		break;
	default:
		return -ENOTSUP;
	}
	if (bits == 0U) {
		return -EINVAL;
	}
	psa_set_key_bits(attributes, bits);
	psa_set_key_usage_flags(attributes, usage);
#if PROVIDER_PERSISTENT
	psa_set_key_lifetime(attributes, PSA_KEY_LIFETIME_PERSISTENT);
	psa_set_key_id(attributes, (psa_key_id_t)runtime_id);
#else
	ARG_UNUSED(runtime_id);
#endif
	return 0;
}

/* Record a key PSA just created; destroy it if the table is full. */
static int track(uint32_t runtime_id, psa_key_id_t psa_id)
{
	int ret = slot_add(runtime_id, psa_id);

	if (ret != 0) {
		(void)psa_destroy_key(psa_id);
	}
	return ret;
}

int pqcp_runtime_psa_provider_probe(void)
{
	if (!PROVIDER_PERSISTENT &&
	    !IS_ENABLED(CONFIG_PQCP_RUNTIME_PSA_PROVIDER_ALLOW_VOLATILE)) {
		return -ENOTSUP;
	}
	return status_to_errno(psa_crypto_init());
}

int pqcp_runtime_psa_provider_generate(
	uint32_t key_id,
	const struct pqcp_runtime_key_request *request)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t psa_id = PSA_KEY_ID_NULL;
	psa_status_t status;
	int ret;

	if (request == NULL || slot_find(key_id) != NULL) {
		return -EINVAL;
	}
	if (request->family != PQCP_RUNTIME_KEY_MLKEM_KEYPAIR &&
	    request->family != PQCP_RUNTIME_KEY_MLDSA_KEYPAIR &&
	    request->family != PQCP_RUNTIME_KEY_AEAD) {
		return -ENOTSUP;
	}
	ret = set_attributes(&attributes, key_id, request);
	if (ret != 0) {
		return ret;
	}
	status = psa_generate_key(&attributes, &psa_id);
	psa_reset_key_attributes(&attributes);
	if (status != PSA_SUCCESS) {
		return status_to_errno(status);
	}
	return track(key_id, psa_id);
}

int pqcp_runtime_psa_provider_import(
	uint32_t key_id,
	const struct pqcp_runtime_key_request *request,
	const uint8_t *public_data,
	size_t public_length,
	const uint8_t *secret_data,
	size_t secret_length)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t psa_id = PSA_KEY_ID_NULL;
	const uint8_t *data;
	size_t length;
	psa_status_t status;
	int ret;

	if (request == NULL || slot_find(key_id) != NULL) {
		return -EINVAL;
	}
	switch (request->family) {
	case PQCP_RUNTIME_KEY_MLKEM_PUBLIC:
	case PQCP_RUNTIME_KEY_MLDSA_PUBLIC:
		data = public_data;
		length = public_length;
		break;
	case PQCP_RUNTIME_KEY_MLKEM_KEYPAIR:
		/* PSA imports an ML-KEM key pair as its 64-byte seed. */
		if (secret_length != MLKEM_SEED_BYTES) {
			return -ENOTSUP;
		}
		data = secret_data;
		length = secret_length;
		break;
	case PQCP_RUNTIME_KEY_MLDSA_KEYPAIR:
		/* PSA imports an ML-DSA key pair as its 32-byte seed. */
		if (secret_length != MLDSA_SEED_BYTES) {
			return -ENOTSUP;
		}
		data = secret_data;
		length = secret_length;
		break;
	case PQCP_RUNTIME_KEY_SHARED_SECRET:
	case PQCP_RUNTIME_KEY_AEAD:
		data = secret_data;
		length = secret_length;
		break;
	default:
		return -ENOTSUP;
	}
	if (data == NULL || length == 0U) {
		return -EINVAL;
	}
	ret = set_attributes(&attributes, key_id, request);
	if (ret != 0) {
		return ret;
	}
	status = psa_import_key(&attributes, data, length, &psa_id);
	psa_reset_key_attributes(&attributes);
	if (status != PSA_SUCCESS) {
		return status_to_errno(status);
	}
	return track(key_id, psa_id);
}

int pqcp_runtime_psa_provider_open(
	uint32_t key_id,
	const struct pqcp_runtime_key_request *request)
{
	ARG_UNUSED(request);
	if (slot_find(key_id) != NULL) {
		return 0;
	}
#if PROVIDER_PERSISTENT
	{
		psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
		psa_status_t status = psa_get_key_attributes(
			(psa_key_id_t)key_id, &attributes);

		psa_reset_key_attributes(&attributes);
		if (status != PSA_SUCCESS) {
			return status_to_errno(status);
		}
		return slot_add(key_id, (psa_key_id_t)key_id);
	}
#else
	return -ENOENT;
#endif
}

int pqcp_runtime_psa_provider_export_public(
	uint32_t key_id,
	uint8_t *output,
	size_t output_capacity,
	size_t *output_length)
{
	psa_key_id_t psa_id;
	int ret = lookup(key_id, &psa_id);

	if (ret != 0) {
		return ret;
	}
	if (output == NULL || output_length == NULL) {
		return -EINVAL;
	}
	return status_to_errno(psa_export_public_key(
		psa_id, output, output_capacity, output_length));
}

int pqcp_runtime_psa_provider_sign(
	uint32_t key_id,
	uint32_t level,
	const uint8_t *message,
	size_t message_length,
	const uint8_t *context,
	size_t context_length,
	uint8_t *signature,
	size_t signature_capacity,
	size_t *signature_length)
{
	psa_key_id_t psa_id;
	int ret = lookup(key_id, &psa_id);

	ARG_UNUSED(level);
	ARG_UNUSED(context);
	if (ret != 0) {
		return ret;
	}
	if (context_length != 0U) {
		return -ENOTSUP;
	}
	return status_to_errno(psa_sign_message(
		psa_id, PSA_ALG_ML_DSA, message, message_length,
		signature, signature_capacity, signature_length));
}

int pqcp_runtime_psa_provider_verify(
	uint32_t key_id,
	uint32_t level,
	const uint8_t *message,
	size_t message_length,
	const uint8_t *context,
	size_t context_length,
	const uint8_t *signature,
	size_t signature_length)
{
	psa_key_id_t psa_id;
	int ret = lookup(key_id, &psa_id);

	ARG_UNUSED(level);
	ARG_UNUSED(context);
	if (ret != 0) {
		return ret;
	}
	if (context_length != 0U) {
		return -ENOTSUP;
	}
	return status_to_errno(psa_verify_message(
		psa_id, PSA_ALG_ML_DSA, message, message_length,
		signature, signature_length));
}

int pqcp_runtime_psa_provider_encapsulate(
	uint32_t public_key_id,
	uint32_t level,
	uint32_t secret_key_id,
	const struct pqcp_runtime_key_request *secret_request,
	uint8_t *ciphertext,
	size_t ciphertext_capacity,
	size_t *ciphertext_length)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t psa_id;
	psa_key_id_t secret_id = PSA_KEY_ID_NULL;
	psa_status_t status;
	int ret = lookup(public_key_id, &psa_id);

	ARG_UNUSED(level);
	if (ret != 0) {
		return ret;
	}
	if (secret_request == NULL ||
	    secret_request->family != PQCP_RUNTIME_KEY_SHARED_SECRET) {
		return -EINVAL;
	}
	ret = set_attributes(&attributes, secret_key_id, secret_request);
	if (ret != 0) {
		return ret;
	}
	status = psa_encapsulate(psa_id, PSA_ALG_ML_KEM, &attributes,
				 &secret_id, ciphertext,
				 ciphertext_capacity, ciphertext_length);
	psa_reset_key_attributes(&attributes);
	if (status != PSA_SUCCESS) {
		return status_to_errno(status);
	}
	return track(secret_key_id, secret_id);
}

int pqcp_runtime_psa_provider_decapsulate(
	uint32_t private_key_id,
	uint32_t level,
	const uint8_t *ciphertext,
	size_t ciphertext_length,
	uint32_t secret_key_id,
	const struct pqcp_runtime_key_request *secret_request)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t psa_id;
	psa_key_id_t secret_id = PSA_KEY_ID_NULL;
	psa_status_t status;
	int ret = lookup(private_key_id, &psa_id);

	ARG_UNUSED(level);
	if (ret != 0) {
		return ret;
	}
	if (secret_request == NULL ||
	    secret_request->family != PQCP_RUNTIME_KEY_SHARED_SECRET) {
		return -EINVAL;
	}
	ret = set_attributes(&attributes, secret_key_id, secret_request);
	if (ret != 0) {
		return ret;
	}
	status = psa_decapsulate(psa_id, PSA_ALG_ML_KEM, ciphertext,
				 ciphertext_length, &attributes,
				 &secret_id);
	psa_reset_key_attributes(&attributes);
	if (status != PSA_SUCCESS) {
		return status_to_errno(status);
	}
	return track(secret_key_id, secret_id);
}

int pqcp_runtime_psa_provider_derive(
	uint32_t source_key_id,
	const uint8_t *salt,
	size_t salt_length,
	const uint8_t *info,
	size_t info_length,
	uint32_t derived_key_id,
	const struct pqcp_runtime_key_request *derived_request)
{
	psa_key_derivation_operation_t op =
		PSA_KEY_DERIVATION_OPERATION_INIT;
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t source;
	psa_key_id_t derived = PSA_KEY_ID_NULL;
	psa_status_t status;
	int ret = lookup(source_key_id, &source);

	if (ret != 0) {
		return ret;
	}
	if (derived_request == NULL ||
	    (derived_request->family != PQCP_RUNTIME_KEY_AEAD &&
	     derived_request->family != PQCP_RUNTIME_KEY_SHARED_SECRET)) {
		return -EINVAL;
	}
	ret = set_attributes(&attributes, derived_key_id, derived_request);
	if (ret != 0) {
		return ret;
	}
	status = psa_key_derivation_setup(&op, PSA_ALG_HKDF(PSA_ALG_SHA_256));
	if (status == PSA_SUCCESS) {
		status = psa_key_derivation_input_bytes(
			&op, PSA_KEY_DERIVATION_INPUT_SALT,
			salt, salt_length);
	}
	if (status == PSA_SUCCESS) {
		status = psa_key_derivation_input_key(
			&op, PSA_KEY_DERIVATION_INPUT_SECRET, source);
	}
	if (status == PSA_SUCCESS) {
		status = psa_key_derivation_input_bytes(
			&op, PSA_KEY_DERIVATION_INPUT_INFO,
			info, info_length);
	}
	if (status == PSA_SUCCESS) {
		status = psa_key_derivation_output_key(
			&attributes, &op, &derived);
	}
	(void)psa_key_derivation_abort(&op);
	psa_reset_key_attributes(&attributes);
	if (status != PSA_SUCCESS) {
		return status_to_errno(status);
	}
	return track(derived_key_id, derived);
}

int pqcp_runtime_psa_provider_aead_encrypt(
	uint32_t key_id,
	const uint8_t *nonce,
	size_t nonce_length,
	const uint8_t *aad,
	size_t aad_length,
	const uint8_t *plaintext,
	size_t plaintext_length,
	uint8_t *ciphertext,
	size_t ciphertext_capacity,
	size_t *ciphertext_length)
{
	psa_key_id_t psa_id;
	int ret = lookup(key_id, &psa_id);

	if (ret != 0) {
		return ret;
	}
	return status_to_errno(psa_aead_encrypt(
		psa_id, PSA_ALG_GCM, nonce, nonce_length, aad, aad_length,
		plaintext, plaintext_length, ciphertext,
		ciphertext_capacity, ciphertext_length));
}

int pqcp_runtime_psa_provider_aead_decrypt(
	uint32_t key_id,
	const uint8_t *nonce,
	size_t nonce_length,
	const uint8_t *aad,
	size_t aad_length,
	const uint8_t *ciphertext,
	size_t ciphertext_length,
	uint8_t *plaintext,
	size_t plaintext_capacity,
	size_t *plaintext_length)
{
	psa_key_id_t psa_id;
	int ret = lookup(key_id, &psa_id);

	if (ret != 0) {
		return ret;
	}
	return status_to_errno(psa_aead_decrypt(
		psa_id, PSA_ALG_GCM, nonce, nonce_length, aad, aad_length,
		ciphertext, ciphertext_length, plaintext,
		plaintext_capacity, plaintext_length));
}

int pqcp_runtime_psa_provider_destroy(uint32_t key_id)
{
	struct provider_slot *slot = slot_find(key_id);
	psa_status_t status;

	if (slot == NULL) {
		return -ENOENT;
	}
	status = psa_destroy_key(slot->psa_id);
	memset(slot, 0, sizeof(*slot));
	return status_to_errno(status);
}

#include "aegis/image.h"

#include <string.h>

#include "aegis/byteorder.h"

#define HASH_CHUNK_SIZE 256U

image_result_t image_parse_header(const uint8_t raw[IMAGE_HEADER_SIZE], uint32_t capacity,
                                  image_header_t *header)
{
    static const uint8_t image_magic[4] = {(uint8_t)'A', (uint8_t)'F', (uint8_t)'B', (uint8_t)'L'};

    if ((memcmp(raw, image_magic, sizeof(image_magic)) != 0) ||
        (aegis_get_le16(&raw[4]) != IMAGE_HEADER_VERSION) ||
        (aegis_get_le16(&raw[6]) != IMAGE_HEADER_SIZE) || (aegis_get_le32(&raw[24]) != 0U) ||
        (aegis_get_le32(&raw[28]) != 0U)) {
        return IMAGE_ERR_HEADER;
    }
    header->hw_id = aegis_get_le32(&raw[8]);
    header->sw_version = aegis_get_le32(&raw[12]);
    header->security_version = aegis_get_le32(&raw[16]);
    header->payload_size = aegis_get_le32(&raw[20]);
    /* Written to avoid overflow: payload_size is attacker-controlled. */
    if ((capacity <= IMAGE_HEADER_SIZE) || (header->payload_size == 0U) ||
        (header->payload_size > (capacity - IMAGE_HEADER_SIZE))) {
        return IMAGE_ERR_HEADER;
    }
    (void)memcpy(header->payload_sha256, &raw[32], CRYPTO_SHA256_SIZE);
    (void)memcpy(header->signature, &raw[IMAGE_SIGNED_SIZE], CRYPTO_P256_SIG_SIZE);
    return IMAGE_OK;
}

image_result_t image_read_header(const flash_dev_t *flash, uint32_t base, uint32_t capacity,
                                 image_header_t *header)
{
    uint8_t raw[IMAGE_HEADER_SIZE];

    if (flash->read(flash->ctx, base, raw, IMAGE_HEADER_SIZE) != AEGIS_OK) {
        return IMAGE_ERR_FLASH;
    }
    return image_parse_header(raw, capacity, header);
}

image_result_t image_verifier_start(image_verifier_t *verifier, const flash_dev_t *flash,
                                    uint32_t base, uint32_t capacity, const image_policy_t *policy)
{
    uint8_t raw[IMAGE_HEADER_SIZE];
    uint8_t digest[CRYPTO_SHA256_SIZE];

    if (flash->read(flash->ctx, base, raw, IMAGE_HEADER_SIZE) != AEGIS_OK) {
        return IMAGE_ERR_FLASH;
    }
    const image_result_t parsed = image_parse_header(raw, capacity, &verifier->header);
    if (parsed != IMAGE_OK) {
        return parsed;
    }
    /* Authenticity first: no header field is acted upon before the signature holds. */
    if (!crypto_sha256(raw, IMAGE_SIGNED_SIZE, digest) ||
        !crypto_ecdsa_p256_verify(policy->public_key, digest, verifier->header.signature)) {
        return IMAGE_ERR_SIGNATURE;
    }
    if (verifier->header.hw_id != policy->hw_id) {
        return IMAGE_ERR_HW_MISMATCH;
    }
    if (verifier->header.security_version < policy->min_security_version) {
        return IMAGE_ERR_ROLLBACK;
    }
    if (!crypto_sha256_start(&verifier->sha)) {
        return IMAGE_ERR_DIGEST;
    }
    verifier->flash = flash;
    verifier->base = base;
    verifier->hashed = 0U;
    return IMAGE_PENDING;
}

image_result_t image_verifier_step(image_verifier_t *verifier, uint32_t max_bytes)
{
    uint8_t chunk[HASH_CHUNK_SIZE];
    uint8_t digest[CRYPTO_SHA256_SIZE];
    uint32_t budget = max_bytes;

    while ((verifier->hashed < verifier->header.payload_size) && (budget > 0U)) {
        uint32_t length = verifier->header.payload_size - verifier->hashed;
        if (length > HASH_CHUNK_SIZE) {
            length = HASH_CHUNK_SIZE;
        }
        if (length > budget) {
            length = budget;
        }
        if (verifier->flash->read(verifier->flash->ctx,
                                  verifier->base + IMAGE_HEADER_SIZE + verifier->hashed, chunk,
                                  length) != AEGIS_OK) {
            return IMAGE_ERR_FLASH;
        }
        if (!crypto_sha256_update(&verifier->sha, chunk, length)) {
            return IMAGE_ERR_DIGEST;
        }
        verifier->hashed += length;
        budget -= length;
    }
    if (verifier->hashed < verifier->header.payload_size) {
        return IMAGE_PENDING;
    }
    if (!crypto_sha256_finish(&verifier->sha, digest) ||
        !crypto_equal_constant_time(digest, verifier->header.payload_sha256, CRYPTO_SHA256_SIZE)) {
        return IMAGE_ERR_DIGEST;
    }
    return IMAGE_OK;
}

image_result_t image_verify(const flash_dev_t *flash, uint32_t base, uint32_t capacity,
                            const image_policy_t *policy, image_header_t *header)
{
    image_verifier_t verifier;
    image_result_t result = image_verifier_start(&verifier, flash, base, capacity, policy);

    while (result == IMAGE_PENDING) {
        result = image_verifier_step(&verifier, UINT32_MAX);
    }
    if ((result == IMAGE_OK) && (header != NULL)) {
        *header = verifier.header;
    }
    return result;
}

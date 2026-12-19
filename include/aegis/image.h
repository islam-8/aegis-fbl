/**
 * @file image.h
 * @brief Signed firmware image format and incremental verification (ADR-0003).
 *
 * Header (128 bytes, little-endian), payload follows immediately:
 *   0  magic "AFBL"        4  header_version u16   6  header_size u16
 *   8  hw_id u32          12  sw_version u32      16  security_version u32
 *  20  payload_size u32   24  reserved (8 x 0)    32  payload SHA-256
 *  64  ECDSA-P256 signature over SHA-256(header[0..63])
 */
#ifndef AEGIS_IMAGE_H
#define AEGIS_IMAGE_H

#include "aegis/crypto.h"
#include "aegis/flash.h"

#ifdef __cplusplus
extern "C" {
#endif

#define IMAGE_HEADER_SIZE 128U
#define IMAGE_SIGNED_SIZE 64U
#define IMAGE_HEADER_VERSION 1U

/** Result codes; the numeric values are returned by the checkMemory routine. */
typedef enum {
    IMAGE_OK = 0,
    IMAGE_ERR_HEADER = 1,
    IMAGE_ERR_HW_MISMATCH = 2,
    IMAGE_ERR_ROLLBACK = 3,
    IMAGE_ERR_DIGEST = 4,
    IMAGE_ERR_SIGNATURE = 5,
    IMAGE_ERR_FLASH = 6,
    IMAGE_ERR_STATE = 7,
    IMAGE_PENDING = 255
} image_result_t;

typedef struct {
    uint32_t hw_id;
    uint32_t sw_version;
    uint32_t security_version;
    uint32_t payload_size;
    uint8_t payload_sha256[CRYPTO_SHA256_SIZE];
    uint8_t signature[CRYPTO_P256_SIG_SIZE];
} image_header_t;

typedef struct {
    uint32_t hw_id;
    const uint8_t *public_key;
    uint32_t min_security_version;
} image_policy_t;

typedef struct {
    const flash_dev_t *flash;
    uint32_t base;
    uint32_t hashed;
    image_header_t header;
    crypto_sha256_t sha;
} image_verifier_t;

image_result_t image_parse_header(const uint8_t raw[IMAGE_HEADER_SIZE], uint32_t capacity,
                                  image_header_t *header);
image_result_t image_read_header(const flash_dev_t *flash, uint32_t base, uint32_t capacity,
                                 image_header_t *header);
/** Checks header, signature, hardware ID and anti-rollback; then returns IMAGE_PENDING. */
image_result_t image_verifier_start(image_verifier_t *verifier, const flash_dev_t *flash,
                                    uint32_t base, uint32_t capacity, const image_policy_t *policy);
/** Hashes at most max_bytes of payload per call (cooperative scheduling). */
image_result_t image_verifier_step(image_verifier_t *verifier, uint32_t max_bytes);
/** Blocking convenience wrapper used at boot time. */
image_result_t image_verify(const flash_dev_t *flash, uint32_t base, uint32_t capacity,
                            const image_policy_t *policy, image_header_t *header);

#ifdef __cplusplus
}
#endif

#endif /* AEGIS_IMAGE_H */

/**
 * @file crypto.h
 * @brief Cryptographic primitives. The host build binds these to mbed TLS; on a
 *        production ECU the same interface is served by an HSM driver.
 */
#ifndef AEGIS_CRYPTO_H
#define AEGIS_CRYPTO_H

#include "aegis/types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CRYPTO_SHA256_SIZE 32U
#define CRYPTO_P256_PUBKEY_SIZE 65U /**< Uncompressed SEC1 point: 0x04 || X || Y */
#define CRYPTO_P256_SIG_SIZE 64U    /**< Raw r || s */

/** Opaque storage for a streaming SHA-256 context. */
typedef struct {
    uint64_t storage[32];
} crypto_sha256_t;

bool crypto_sha256_start(crypto_sha256_t *ctx);
bool crypto_sha256_update(crypto_sha256_t *ctx, const uint8_t *data, size_t length);
bool crypto_sha256_finish(crypto_sha256_t *ctx, uint8_t digest[CRYPTO_SHA256_SIZE]);
bool crypto_sha256(const uint8_t *data, size_t length, uint8_t digest[CRYPTO_SHA256_SIZE]);
bool crypto_hmac_sha256(const uint8_t *key, size_t key_length, const uint8_t *data, size_t length,
                        uint8_t mac[CRYPTO_SHA256_SIZE]);
bool crypto_ecdsa_p256_verify(const uint8_t public_key[CRYPTO_P256_PUBKEY_SIZE],
                              const uint8_t digest[CRYPTO_SHA256_SIZE],
                              const uint8_t signature[CRYPTO_P256_SIG_SIZE]);
bool crypto_equal_constant_time(const uint8_t *a, const uint8_t *b, size_t length);

#ifdef __cplusplus
}
#endif

#endif /* AEGIS_CRYPTO_H */

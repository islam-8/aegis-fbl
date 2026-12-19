/**
 * @file crypto_mbedtls.c
 * @brief Binds crypto.h to mbed TLS (2.28 LTS and 3.x).
 */
#include "aegis/crypto.h"

#include "mbedtls/bignum.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/ecp.h"
#include "mbedtls/md.h"
#include "mbedtls/sha256.h"
#include "mbedtls/version.h"

#define P256_SCALAR_SIZE 32U

/* crypto_sha256_t is opaque caller-provided storage, so no allocation is needed. */
_Static_assert(sizeof(mbedtls_sha256_context) <= sizeof(crypto_sha256_t),
               "crypto_sha256_t is too small for mbedtls_sha256_context");
_Static_assert(_Alignof(mbedtls_sha256_context) <= _Alignof(crypto_sha256_t),
               "crypto_sha256_t is not aligned strictly enough for mbedtls_sha256_context");

static mbedtls_sha256_context *sha_context(crypto_sha256_t *ctx)
{
    return (mbedtls_sha256_context *)ctx->storage;
}

bool crypto_sha256_start(crypto_sha256_t *ctx)
{
    mbedtls_sha256_init(sha_context(ctx));
#if MBEDTLS_VERSION_MAJOR >= 3
    return mbedtls_sha256_starts(sha_context(ctx), 0) == 0;
#else
    return mbedtls_sha256_starts_ret(sha_context(ctx), 0) == 0;
#endif
}

bool crypto_sha256_update(crypto_sha256_t *ctx, const uint8_t *data, size_t length)
{
#if MBEDTLS_VERSION_MAJOR >= 3
    return mbedtls_sha256_update(sha_context(ctx), data, length) == 0;
#else
    return mbedtls_sha256_update_ret(sha_context(ctx), data, length) == 0;
#endif
}

bool crypto_sha256_finish(crypto_sha256_t *ctx, uint8_t digest[CRYPTO_SHA256_SIZE])
{
#if MBEDTLS_VERSION_MAJOR >= 3
    const bool ok = mbedtls_sha256_finish(sha_context(ctx), digest) == 0;
#else
    const bool ok = mbedtls_sha256_finish_ret(sha_context(ctx), digest) == 0;
#endif
    mbedtls_sha256_free(sha_context(ctx));
    return ok;
}

bool crypto_sha256(const uint8_t *data, size_t length, uint8_t digest[CRYPTO_SHA256_SIZE])
{
    crypto_sha256_t ctx;

    return crypto_sha256_start(&ctx) && crypto_sha256_update(&ctx, data, length) &&
           crypto_sha256_finish(&ctx, digest);
}

bool crypto_hmac_sha256(const uint8_t *key, size_t key_length, const uint8_t *data, size_t length,
                        uint8_t mac[CRYPTO_SHA256_SIZE])
{
    const mbedtls_md_info_t *info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);

    return (info != NULL) && (mbedtls_md_hmac(info, key, key_length, data, length, mac) == 0);
}

bool crypto_ecdsa_p256_verify(const uint8_t public_key[CRYPTO_P256_PUBKEY_SIZE],
                              const uint8_t digest[CRYPTO_SHA256_SIZE],
                              const uint8_t signature[CRYPTO_P256_SIG_SIZE])
{
    mbedtls_ecp_group group;
    mbedtls_ecp_point point;
    mbedtls_mpi r;
    mbedtls_mpi s;

    mbedtls_ecp_group_init(&group);
    mbedtls_ecp_point_init(&point);
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);

    const bool valid =
        (mbedtls_ecp_group_load(&group, MBEDTLS_ECP_DP_SECP256R1) == 0) &&
        (mbedtls_ecp_point_read_binary(&group, &point, public_key, CRYPTO_P256_PUBKEY_SIZE) == 0) &&
        (mbedtls_ecp_check_pubkey(&group, &point) == 0) &&
        (mbedtls_mpi_read_binary(&r, signature, P256_SCALAR_SIZE) == 0) &&
        (mbedtls_mpi_read_binary(&s, &signature[P256_SCALAR_SIZE], P256_SCALAR_SIZE) == 0) &&
        (mbedtls_ecdsa_verify(&group, digest, CRYPTO_SHA256_SIZE, &point, &r, &s) == 0);

    mbedtls_mpi_free(&s);
    mbedtls_mpi_free(&r);
    mbedtls_ecp_point_free(&point);
    mbedtls_ecp_group_free(&group);
    return valid;
}

bool crypto_equal_constant_time(const uint8_t *a, const uint8_t *b, size_t length)
{
    volatile uint8_t difference = 0U;

    for (size_t i = 0U; i < length; i++) {
        difference = (uint8_t)(difference | (uint8_t)(a[i] ^ b[i]));
    }
    return difference == 0U;
}

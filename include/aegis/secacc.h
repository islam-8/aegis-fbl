/**
 * @file secacc.h
 * @brief UDS SecurityAccess: HMAC-SHA256 challenge-response (ADR-0005).
 *
 * key = HMAC-SHA256(ecu_key, level || seed), truncated to 16 bytes. The failed
 * attempt counter is persisted before the key is checked, so removing power
 * during verification does not grant a free guess.
 */
#ifndef AEGIS_SECACC_H
#define AEGIS_SECACC_H

#include "aegis/nvm.h"

#ifdef __cplusplus
extern "C" {
#endif

#define SECACC_SEED_SIZE 16U
#define SECACC_KEY_SIZE 16U
#define SECACC_MAX_ATTEMPTS 3U

typedef bool (*aegis_rng_t)(void *ctx, uint8_t *out, size_t length);

typedef struct {
    const uint8_t *ecu_key;
    aegis_rng_t rng;
    void *rng_ctx;
    nvm_t *nvm;
    uint64_t delay_us;
    uint64_t locked_until_us;
    uint8_t seed[SECACC_SEED_SIZE];
    bool seed_outstanding;
    bool unlocked;
} secacc_t;

void secacc_init(secacc_t *sa, const uint8_t *ecu_key, aegis_rng_t rng, void *rng_ctx, nvm_t *nvm,
                 uint64_t delay_us, uint64_t now_us);
void secacc_lock(secacc_t *sa);
/** Returns a UDS negative response code, or 0 on success. */
uint8_t secacc_request_seed(secacc_t *sa, uint8_t seed[SECACC_SEED_SIZE], uint64_t now_us);
/** Returns a UDS negative response code, or 0 on success. */
uint8_t secacc_send_key(secacc_t *sa, uint8_t level, const uint8_t key[SECACC_KEY_SIZE],
                        uint64_t now_us);

#ifdef __cplusplus
}
#endif

#endif /* AEGIS_SECACC_H */

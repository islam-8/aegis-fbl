#include "aegis/secacc.h"

#include <string.h>

#include "aegis/crypto.h"
#include "aegis/uds.h"

#define SECACC_ECU_KEY_SIZE 32U

void secacc_init(secacc_t *sa, const uint8_t *ecu_key, aegis_rng_t rng, void *rng_ctx, nvm_t *nvm,
                 uint64_t delay_us, uint64_t now_us)
{
    (void)memset(sa, 0, sizeof(*sa));
    sa->ecu_key = ecu_key;
    sa->rng = rng;
    sa->rng_ctx = rng_ctx;
    sa->nvm = nvm;
    sa->delay_us = delay_us;
    /* A power cycle must not shortcut the delay after too many wrong keys. */
    if (nvm->current.security_failed_attempts >= SECACC_MAX_ATTEMPTS) {
        sa->locked_until_us = now_us + delay_us;
    }
}

void secacc_lock(secacc_t *sa)
{
    sa->unlocked = false;
    sa->seed_outstanding = false;
}

static bool store_attempts(secacc_t *sa, uint8_t attempts)
{
    boot_record_t record = sa->nvm->current;

    record.security_failed_attempts = attempts;
    return nvm_commit(sa->nvm, &record) == AEGIS_OK;
}

static uint8_t check_delay(secacc_t *sa, uint64_t now_us)
{
    if (sa->nvm->current.security_failed_attempts < SECACC_MAX_ATTEMPTS) {
        return UDS_NRC_POSITIVE;
    }
    if (now_us < sa->locked_until_us) {
        return UDS_NRC_TIME_DELAY_NOT_EXPIRED;
    }
    /* One further attempt per expired delay. */
    return store_attempts(sa, SECACC_MAX_ATTEMPTS - 1U) ? UDS_NRC_POSITIVE
                                                        : UDS_NRC_CONDITIONS_NOT_CORRECT;
}

uint8_t secacc_request_seed(secacc_t *sa, uint8_t seed[SECACC_SEED_SIZE], uint64_t now_us)
{
    if (sa->unlocked) {
        (void)memset(seed, 0, SECACC_SEED_SIZE); /* ISO 14229-1: zero seed when unlocked */
        return UDS_NRC_POSITIVE;
    }
    const uint8_t nrc = check_delay(sa, now_us);
    if (nrc != UDS_NRC_POSITIVE) {
        return nrc;
    }
    if (!sa->rng(sa->rng_ctx, sa->seed, SECACC_SEED_SIZE)) {
        return UDS_NRC_CONDITIONS_NOT_CORRECT;
    }
    uint8_t any_bit = 0U;
    for (size_t i = 0U; i < SECACC_SEED_SIZE; i++) {
        any_bit = (uint8_t)(any_bit | sa->seed[i]);
    }
    if (any_bit == 0U) {
        sa->seed[0] = 1U; /* an all-zero seed means "already unlocked" */
    }
    sa->seed_outstanding = true;
    (void)memcpy(seed, sa->seed, SECACC_SEED_SIZE);
    return UDS_NRC_POSITIVE;
}

uint8_t secacc_send_key(secacc_t *sa, uint8_t level, const uint8_t key[SECACC_KEY_SIZE],
                        uint64_t now_us)
{
    uint8_t message[1U + SECACC_SEED_SIZE];
    uint8_t mac[CRYPTO_SHA256_SIZE];

    if (!sa->seed_outstanding) {
        return UDS_NRC_REQUEST_SEQUENCE_ERROR;
    }
    const uint8_t nrc = check_delay(sa, now_us);
    if (nrc != UDS_NRC_POSITIVE) {
        return nrc;
    }
    sa->seed_outstanding = false; /* seeds are single use */

    const uint8_t attempts = (uint8_t)(sa->nvm->current.security_failed_attempts + 1U);
    if (!store_attempts(sa, attempts)) { /* persisted before the key is judged */
        return UDS_NRC_CONDITIONS_NOT_CORRECT;
    }
    message[0] = level;
    (void)memcpy(&message[1], sa->seed, SECACC_SEED_SIZE);
    const bool match =
        crypto_hmac_sha256(sa->ecu_key, SECACC_ECU_KEY_SIZE, message, sizeof(message), mac) &&
        crypto_equal_constant_time(mac, key, SECACC_KEY_SIZE);
    if (match) {
        if (!store_attempts(sa, 0U)) {
            return UDS_NRC_CONDITIONS_NOT_CORRECT;
        }
        sa->unlocked = true;
        return UDS_NRC_POSITIVE;
    }
    if (attempts >= SECACC_MAX_ATTEMPTS) {
        sa->locked_until_us = now_us + sa->delay_us;
        return UDS_NRC_EXCEEDED_ATTEMPTS;
    }
    return UDS_NRC_INVALID_KEY;
}

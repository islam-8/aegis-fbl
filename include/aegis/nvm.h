/**
 * @file nvm.h
 * @brief Power-fail-safe boot journal across two flash sectors (ADR-0002).
 *
 * Every state change is one CRC-protected record appended to flash. The newest
 * valid record wins, so a change is either fully visible or not visible at all.
 */
#ifndef AEGIS_NVM_H
#define AEGIS_NVM_H

#include "aegis/layout.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NVM_RECORD_SIZE 48U
#define NVM_RECORDS_PER_SECTOR (AEGIS_SECTOR_SIZE / NVM_RECORD_SIZE)
#define NVM_FLAG_PROGRAMMING_REQUEST 0x01U
#define NVM_FINGERPRINT_SIZE 16U

#define DTC_PROGRAMMING_FAILURE 0U
#define DTC_MEMORY_INTEGRITY 1U
#define DTC_SOFTWARE_ROLLBACK 2U
#define DTC_SECURITY_LOCKOUT 3U
#define DTC_COUNT 4U
#define DTC_STATUS_FAILED_CONFIRMED 0x09U /**< testFailed | confirmedDTC */

/** Slot states, stored as one byte in the journal. */
enum {
    SLOT_EMPTY = 0,     /**< Contents must not be trusted. */
    SLOT_VERIFIED = 1,  /**< Downloaded and verified, not yet proven at runtime. */
    SLOT_CONFIRMED = 2, /**< Ran successfully at least once. */
    SLOT_REJECTED = 3   /**< Failed verification or trial; never booted again. */
};

typedef struct {
    uint32_t sequence;
    uint8_t confirmed_slot;
    uint8_t trial_slot;
    uint8_t trial_attempts_left;
    uint8_t flags;
    uint8_t slot_state[AEGIS_SLOT_COUNT];
    uint8_t security_failed_attempts;
    uint32_t min_security_version;
    uint8_t dtc_status[DTC_COUNT];
    uint8_t fingerprint[NVM_FINGERPRINT_SIZE];
} boot_record_t;

typedef struct {
    const flash_dev_t *flash;
    uint32_t sector;     /**< Sector (0/1) holding the newest record. */
    uint32_t next_index; /**< Next free record position in that sector. */
    boot_record_t current;
} nvm_t;

/** Loads the newest valid record; a blank journal yields the defaults. */
aegis_status_t nvm_mount(nvm_t *nvm, const flash_dev_t *flash);
/** Atomically replaces the current record. */
aegis_status_t nvm_commit(nvm_t *nvm, const boot_record_t *record);

#ifdef __cplusplus
}
#endif

#endif /* AEGIS_NVM_H */

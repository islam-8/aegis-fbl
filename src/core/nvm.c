#include "aegis/nvm.h"

#include <string.h>

#include "aegis/byteorder.h"
#include "aegis/crc32.h"

#define NVM_MAGIC 0x4C4E524AU /* "JRNL" */
#define NVM_OFFSET_CRC 44U

static void boot_record_defaults(boot_record_t *record)
{
    (void)memset(record, 0, sizeof(*record));
    record->confirmed_slot = AEGIS_SLOT_NONE;
    record->trial_slot = AEGIS_SLOT_NONE;
}

static uint32_t record_address(uint32_t sector, uint32_t index)
{
    return AEGIS_JOURNAL_ADDR + (sector * AEGIS_SECTOR_SIZE) + (index * NVM_RECORD_SIZE);
}

static void encode(const boot_record_t *record, uint8_t raw[NVM_RECORD_SIZE])
{
    (void)memset(raw, 0, NVM_RECORD_SIZE);
    aegis_put_le32(&raw[0], NVM_MAGIC);
    aegis_put_le32(&raw[4], record->sequence);
    raw[8] = record->confirmed_slot;
    raw[9] = record->trial_slot;
    raw[10] = record->trial_attempts_left;
    raw[11] = record->flags;
    raw[12] = record->slot_state[AEGIS_SLOT_A];
    raw[13] = record->slot_state[AEGIS_SLOT_B];
    raw[14] = record->security_failed_attempts;
    aegis_put_le32(&raw[16], record->min_security_version);
    (void)memcpy(&raw[20], record->dtc_status, DTC_COUNT);
    (void)memcpy(&raw[24], record->fingerprint, NVM_FINGERPRINT_SIZE);
    aegis_put_le32(&raw[NVM_OFFSET_CRC], aegis_crc32(raw, NVM_OFFSET_CRC));
}

static bool slot_reference_valid(uint8_t slot)
{
    return (slot == AEGIS_SLOT_A) || (slot == AEGIS_SLOT_B) || (slot == AEGIS_SLOT_NONE);
}

static bool decode(const uint8_t raw[NVM_RECORD_SIZE], boot_record_t *record)
{
    if ((aegis_get_le32(&raw[0]) != NVM_MAGIC) ||
        (aegis_get_le32(&raw[NVM_OFFSET_CRC]) != aegis_crc32(raw, NVM_OFFSET_CRC))) {
        return false;
    }
    record->sequence = aegis_get_le32(&raw[4]);
    record->confirmed_slot = raw[8];
    record->trial_slot = raw[9];
    record->trial_attempts_left = raw[10];
    record->flags = raw[11];
    record->slot_state[AEGIS_SLOT_A] = raw[12];
    record->slot_state[AEGIS_SLOT_B] = raw[13];
    record->security_failed_attempts = raw[14];
    record->min_security_version = aegis_get_le32(&raw[16]);
    (void)memcpy(record->dtc_status, &raw[20], DTC_COUNT);
    (void)memcpy(record->fingerprint, &raw[24], NVM_FINGERPRINT_SIZE);

    return slot_reference_valid(record->confirmed_slot) &&
           slot_reference_valid(record->trial_slot) &&
           (record->slot_state[AEGIS_SLOT_A] <= (uint8_t)SLOT_REJECTED) &&
           (record->slot_state[AEGIS_SLOT_B] <= (uint8_t)SLOT_REJECTED);
}

static bool is_erased(const uint8_t raw[NVM_RECORD_SIZE])
{
    for (size_t i = 0U; i < NVM_RECORD_SIZE; i++) {
        if (raw[i] != 0xFFU) {
            return false;
        }
    }
    return true;
}

aegis_status_t nvm_mount(nvm_t *nvm, const flash_dev_t *flash)
{
    uint8_t raw[NVM_RECORD_SIZE];
    uint32_t next_free[2] = {0U, 0U};
    bool found = false;

    nvm->flash = flash;
    nvm->sector = 0U;
    boot_record_defaults(&nvm->current);

    for (uint32_t sector = 0U; sector < 2U; sector++) {
        for (uint32_t index = 0U; index < NVM_RECORDS_PER_SECTOR; index++) {
            const aegis_status_t status =
                flash->read(flash->ctx, record_address(sector, index), raw, NVM_RECORD_SIZE);
            if (status != AEGIS_OK) {
                return status;
            }
            if (!is_erased(raw)) {
                boot_record_t candidate;
                /* Torn records occupy their position but are never used. */
                next_free[sector] = index + 1U;
                if (decode(raw, &candidate) &&
                    (!found || (candidate.sequence > nvm->current.sequence))) {
                    nvm->current = candidate;
                    nvm->sector = sector;
                    found = true;
                }
            }
        }
    }
    nvm->next_index = next_free[nvm->sector];
    return AEGIS_OK;
}

aegis_status_t nvm_commit(nvm_t *nvm, const boot_record_t *record)
{
    const flash_dev_t *flash = nvm->flash;
    boot_record_t next = *record;
    uint8_t raw[NVM_RECORD_SIZE];
    uint8_t check[NVM_RECORD_SIZE];
    uint32_t sector = nvm->sector;
    uint32_t index = nvm->next_index;
    aegis_status_t status;

    next.sequence = nvm->current.sequence + 1U;
    encode(&next, raw);

    if (index >= NVM_RECORDS_PER_SECTOR) {
        /* Compaction: the newest record stays in the full sector until the new one exists. */
        sector = 1U - sector;
        index = 0U;
        status = flash->erase_sector(flash->ctx, AEGIS_JOURNAL_ADDR + (sector * AEGIS_SECTOR_SIZE));
        if (status != AEGIS_OK) {
            return status;
        }
    } else {
        nvm->next_index = index + 1U; /* consume the position even if programming fails */
    }

    status = flash->program(flash->ctx, record_address(sector, index), raw, NVM_RECORD_SIZE);
    if (status != AEGIS_OK) {
        return status;
    }
    status = flash->read(flash->ctx, record_address(sector, index), check, NVM_RECORD_SIZE);
    if ((status != AEGIS_OK) || (memcmp(raw, check, NVM_RECORD_SIZE) != 0)) {
        return AEGIS_ERR_FLASH;
    }
    nvm->sector = sector;
    nvm->next_index = index + 1U;
    nvm->current = next;
    return AEGIS_OK;
}

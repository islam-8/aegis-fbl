#include "aegis/update.h"

#include <string.h>

void update_init(update_t *update, const boot_ctx_t *boot)
{
    (void)memset(update, 0, sizeof(*update));
    update->boot = boot;
    update->state = UPDATE_IDLE;
}

void update_abort(update_t *update)
{
    update->state = UPDATE_IDLE;
    update->residue_length = 0U;
}

static uint32_t target_address(const update_t *update)
{
    return aegis_slot_address(update->boot->layout, update->target);
}

aegis_status_t update_erase_start(update_t *update)
{
    boot_record_t record = update->boot->nvm->current;
    /* Never the confirmed slot: that is the image we fall back to. */
    const uint8_t target =
        (record.confirmed_slot == AEGIS_SLOT_A) ? (uint8_t)AEGIS_SLOT_B : (uint8_t)AEGIS_SLOT_A;

    record.slot_state[target] = (uint8_t)SLOT_EMPTY;
    if (record.trial_slot == target) {
        record.trial_slot = AEGIS_SLOT_NONE;
        record.trial_attempts_left = 0U;
    }
    /* Journal first, then erase (D-02): a half-erased slot is never bootable. */
    const aegis_status_t status = nvm_commit(update->boot->nvm, &record);
    if (status != AEGIS_OK) {
        update->state = UPDATE_IDLE;
        return status;
    }
    update->target = target;
    update->erase_offset = 0U;
    update->state = UPDATE_ERASING;
    return AEGIS_OK;
}

aegis_status_t update_erase_step(update_t *update)
{
    const flash_dev_t *flash = update->boot->flash;

    if (update->state != UPDATE_ERASING) {
        return AEGIS_ERR_STATE;
    }
    const aegis_status_t status =
        flash->erase_sector(flash->ctx, target_address(update) + update->erase_offset);
    if (status != AEGIS_OK) {
        update->state = UPDATE_IDLE;
        return status;
    }
    update->erase_offset += AEGIS_SECTOR_SIZE;
    if (update->erase_offset >= update->boot->layout->slot_size) {
        update->state = UPDATE_ERASED;
        return AEGIS_OK;
    }
    return AEGIS_PENDING;
}

aegis_status_t update_download_begin(update_t *update, uint32_t address, uint32_t size)
{
    if (update->state != UPDATE_ERASED) {
        return AEGIS_ERR_STATE;
    }
    if ((address != UPDATE_DOWNLOAD_ADDRESS) || (size <= IMAGE_HEADER_SIZE) ||
        (size > update->boot->layout->slot_size)) {
        return AEGIS_ERR_PARAM;
    }
    update->expected_size = size;
    update->received = 0U;
    update->programmed = 0U;
    update->residue_length = 0U;
    update->state = UPDATE_DOWNLOADING;
    return AEGIS_OK;
}

static aegis_status_t program_phrases(update_t *update, const uint8_t *data, uint32_t length)
{
    const flash_dev_t *flash = update->boot->flash;
    const aegis_status_t status =
        flash->program(flash->ctx, target_address(update) + update->programmed, data, length);

    if (status == AEGIS_OK) {
        update->programmed += length;
    } else {
        update->state = UPDATE_IDLE;
    }
    return status;
}

aegis_status_t update_download_write(update_t *update, const uint8_t *data, uint32_t length)
{
    uint32_t offset = 0U;
    aegis_status_t status = AEGIS_OK;

    if (update->state != UPDATE_DOWNLOADING) {
        return AEGIS_ERR_STATE;
    }
    if (length > (update->expected_size - update->received)) {
        return AEGIS_ERR_PARAM;
    }
    /* Flash is written in whole phrases; keep the unaligned tail for later. */
    if (update->residue_length > 0U) {
        while ((update->residue_length < AEGIS_PHRASE_SIZE) && (offset < length)) {
            update->residue[update->residue_length] = data[offset];
            update->residue_length++;
            offset++;
        }
        if (update->residue_length == AEGIS_PHRASE_SIZE) {
            status = program_phrases(update, update->residue, AEGIS_PHRASE_SIZE);
            update->residue_length = 0U;
        }
    }
    const uint32_t whole = ((length - offset) / AEGIS_PHRASE_SIZE) * AEGIS_PHRASE_SIZE;
    if ((status == AEGIS_OK) && (whole > 0U)) {
        status = program_phrases(update, &data[offset], whole);
        offset += whole;
    }
    if (status != AEGIS_OK) {
        return status;
    }
    while (offset < length) {
        update->residue[update->residue_length] = data[offset];
        update->residue_length++;
        offset++;
    }
    update->received += length;
    return AEGIS_OK;
}

aegis_status_t update_download_finish(update_t *update)
{
    if ((update->state != UPDATE_DOWNLOADING) || (update->received != update->expected_size)) {
        return AEGIS_ERR_STATE;
    }
    if (update->residue_length > 0U) {
        (void)memset(&update->residue[update->residue_length], 0xFF,
                     AEGIS_PHRASE_SIZE - update->residue_length);
        const aegis_status_t status = program_phrases(update, update->residue, AEGIS_PHRASE_SIZE);
        if (status != AEGIS_OK) {
            return status;
        }
        update->residue_length = 0U;
    }
    update->state = UPDATE_TRANSFERRED;
    return AEGIS_OK;
}

static image_result_t finish_verification(update_t *update, image_result_t result)
{
    boot_record_t record = update->boot->nvm->current;

    record.slot_state[update->target] =
        (result == IMAGE_OK) ? (uint8_t)SLOT_VERIFIED : (uint8_t)SLOT_REJECTED;
    if (nvm_commit(update->boot->nvm, &record) != AEGIS_OK) {
        update->state = UPDATE_IDLE;
        return IMAGE_ERR_FLASH;
    }
    update->state = (result == IMAGE_OK) ? UPDATE_VERIFIED : UPDATE_IDLE;
    return result;
}

image_result_t update_verify_start(update_t *update)
{
    const boot_ctx_t *boot = update->boot;
    const image_policy_t policy = {
        .hw_id = boot->hw_id,
        .public_key = boot->public_key,
        .min_security_version = boot->nvm->current.min_security_version,
    };

    if (update->state != UPDATE_TRANSFERRED) {
        return IMAGE_ERR_STATE;
    }
    image_result_t result = image_verifier_start(
        &update->verifier, boot->flash, target_address(update), boot->layout->slot_size, &policy);
    if ((result == IMAGE_PENDING) &&
        ((IMAGE_HEADER_SIZE + update->verifier.header.payload_size) != update->expected_size)) {
        result = IMAGE_ERR_HEADER;
    }
    if (result != IMAGE_PENDING) {
        return finish_verification(update, result);
    }
    update->state = UPDATE_VERIFYING;
    return IMAGE_PENDING;
}

image_result_t update_verify_step(update_t *update)
{
    if (update->state != UPDATE_VERIFYING) {
        return IMAGE_ERR_STATE;
    }
    const image_result_t result = image_verifier_step(&update->verifier, UPDATE_VERIFY_STEP_BYTES);
    if (result == IMAGE_PENDING) {
        return IMAGE_PENDING;
    }
    return finish_verification(update, result);
}

image_result_t update_activate(update_t *update)
{
    boot_record_t record = update->boot->nvm->current;
    image_header_t header;

    if ((update->state != UPDATE_VERIFIED) ||
        (record.slot_state[update->target] != (uint8_t)SLOT_VERIFIED)) {
        return IMAGE_ERR_STATE;
    }
    const image_result_t result = image_read_header(update->boot->flash, target_address(update),
                                                    update->boot->layout->slot_size, &header);
    if (result != IMAGE_OK) {
        return result;
    }
    if (header.security_version < record.min_security_version) {
        return IMAGE_ERR_ROLLBACK;
    }
    /* The commit point of the whole update: one record arms the trial boot. */
    record.trial_slot = update->target;
    record.trial_attempts_left = BOOT_TRIAL_ATTEMPTS;
    if (nvm_commit(update->boot->nvm, &record) != AEGIS_OK) {
        return IMAGE_ERR_FLASH;
    }
    update->state = UPDATE_IDLE;
    return IMAGE_OK;
}

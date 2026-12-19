#include "aegis/boot.h"

static uint8_t other_slot(uint8_t slot)
{
    return (slot == AEGIS_SLOT_A) ? (uint8_t)AEGIS_SLOT_B : (uint8_t)AEGIS_SLOT_A;
}

image_result_t boot_verify_slot(const boot_ctx_t *ctx, uint8_t slot, image_header_t *header)
{
    const image_policy_t policy = {
        .hw_id = ctx->hw_id,
        .public_key = ctx->public_key,
        .min_security_version = ctx->nvm->current.min_security_version,
    };

    return image_verify(ctx->flash, aegis_slot_address(ctx->layout, slot), ctx->layout->slot_size,
                        &policy, header);
}

/* A pending trial is booted while attempts remain; otherwise it is rejected. */
static aegis_status_t try_trial(const boot_ctx_t *ctx, boot_record_t *record,
                                boot_decision_t *decision, bool *changed)
{
    const uint8_t slot = record->trial_slot;
    image_header_t header;

    if (slot == AEGIS_SLOT_NONE) {
        return AEGIS_OK;
    }
    if ((record->trial_attempts_left > 0U) &&
        (record->slot_state[slot] == (uint8_t)SLOT_VERIFIED)) {
        const image_result_t result = boot_verify_slot(ctx, slot, &header);
        if (result == IMAGE_ERR_FLASH) {
            return AEGIS_ERR_FLASH;
        }
        if (result == IMAGE_OK) {
            record->trial_attempts_left--;
            decision->slot = slot;
            decision->reason = BOOT_REASON_TRIAL;
            decision->sw_version = header.sw_version;
            *changed = true;
            return AEGIS_OK;
        }
    }
    record->slot_state[slot] = (uint8_t)SLOT_REJECTED;
    record->trial_slot = AEGIS_SLOT_NONE;
    record->trial_attempts_left = 0U;
    record->dtc_status[DTC_SOFTWARE_ROLLBACK] = DTC_STATUS_FAILED_CONFIRMED;
    decision->rolled_back = true;
    *changed = true;
    return AEGIS_OK;
}

/* The confirmed slot first, then the other slot if it was confirmed earlier. */
static aegis_status_t try_confirmed(const boot_ctx_t *ctx, boot_record_t *record,
                                    boot_decision_t *decision, bool *changed)
{
    const uint8_t preferred = (record->confirmed_slot == AEGIS_SLOT_NONE) ? (uint8_t)AEGIS_SLOT_A
                                                                          : record->confirmed_slot;
    const uint8_t order[AEGIS_SLOT_COUNT] = {preferred, other_slot(preferred)};
    image_header_t header;

    for (uint32_t i = 0U; (i < AEGIS_SLOT_COUNT) && (decision->slot == AEGIS_SLOT_NONE); i++) {
        const uint8_t slot = order[i];
        if (record->slot_state[slot] == (uint8_t)SLOT_CONFIRMED) {
            const image_result_t result = boot_verify_slot(ctx, slot, &header);
            if (result == IMAGE_ERR_FLASH) {
                return AEGIS_ERR_FLASH;
            }
            if (result == IMAGE_OK) {
                decision->slot = slot;
                decision->sw_version = header.sw_version;
                decision->reason =
                    (slot == record->confirmed_slot) ? BOOT_REASON_CONFIRMED : BOOT_REASON_FALLBACK;
                if (record->confirmed_slot != slot) {
                    record->confirmed_slot = slot;
                    *changed = true;
                }
            } else if (result != IMAGE_ERR_ROLLBACK) {
                record->slot_state[slot] = (uint8_t)SLOT_REJECTED;
                record->dtc_status[DTC_MEMORY_INTEGRITY] = DTC_STATUS_FAILED_CONFIRMED;
                *changed = true;
            } else {
                /* Intact but older than the anti-rollback floor: never booted. */
            }
        }
    }
    if ((decision->slot == AEGIS_SLOT_NONE) && (record->confirmed_slot != AEGIS_SLOT_NONE)) {
        record->confirmed_slot = AEGIS_SLOT_NONE;
        *changed = true;
    }
    return AEGIS_OK;
}

aegis_status_t boot_select(const boot_ctx_t *ctx, boot_decision_t *decision)
{
    boot_record_t record = ctx->nvm->current;
    bool changed = false;
    aegis_status_t status;

    decision->slot = AEGIS_SLOT_NONE;
    decision->reason = BOOT_REASON_NO_VALID_APPLICATION;
    decision->rolled_back = false;
    decision->sw_version = 0U;

    if ((record.flags & NVM_FLAG_PROGRAMMING_REQUEST) != 0U) {
        record.flags = (uint8_t)(record.flags & (uint8_t)~NVM_FLAG_PROGRAMMING_REQUEST);
        decision->reason = BOOT_REASON_PROGRAMMING_REQUEST;
        return nvm_commit(ctx->nvm, &record);
    }

    status = try_trial(ctx, &record, decision, &changed);
    if ((status == AEGIS_OK) && (decision->slot == AEGIS_SLOT_NONE)) {
        status = try_confirmed(ctx, &record, decision, &changed);
    }
    if ((status == AEGIS_OK) && changed) {
        status = nvm_commit(ctx->nvm, &record);
    }
    if (status != AEGIS_OK) {
        decision->slot = AEGIS_SLOT_NONE;
        decision->reason = BOOT_REASON_NO_VALID_APPLICATION;
    }
    return status;
}

aegis_status_t boot_confirm(const boot_ctx_t *ctx, uint8_t running_slot)
{
    boot_record_t record = ctx->nvm->current;
    image_header_t header;

    if ((running_slot >= AEGIS_SLOT_COUNT) || (record.trial_slot != running_slot)) {
        return AEGIS_ERR_STATE;
    }
    if (image_read_header(ctx->flash, aegis_slot_address(ctx->layout, running_slot),
                          ctx->layout->slot_size, &header) != IMAGE_OK) {
        return AEGIS_ERR_CORRUPT;
    }
    record.slot_state[running_slot] = (uint8_t)SLOT_CONFIRMED;
    record.confirmed_slot = running_slot;
    record.trial_slot = AEGIS_SLOT_NONE;
    record.trial_attempts_left = 0U;
    if (header.security_version > record.min_security_version) {
        record.min_security_version = header.security_version; /* only after proof of life */
    }
    return nvm_commit(ctx->nvm, &record);
}

/**
 * @file boot.h
 * @brief Boot decision, secure boot, trial boot and rollback (ADR-0002, ADR-0004).
 */
#ifndef AEGIS_BOOT_H
#define AEGIS_BOOT_H

#include "aegis/image.h"
#include "aegis/nvm.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BOOT_TRIAL_ATTEMPTS 3U

typedef struct {
    const flash_dev_t *flash;
    const aegis_layout_t *layout;
    uint32_t hw_id;
    const uint8_t *public_key;
    nvm_t *nvm;
} boot_ctx_t;

typedef enum {
    BOOT_REASON_CONFIRMED = 0,
    BOOT_REASON_TRIAL,
    BOOT_REASON_FALLBACK,
    BOOT_REASON_PROGRAMMING_REQUEST,
    BOOT_REASON_NO_VALID_APPLICATION
} boot_reason_t;

typedef struct {
    boot_reason_t reason;
    uint8_t slot; /**< AEGIS_SLOT_NONE means "stay in the bootloader". */
    bool rolled_back;
    uint32_t sw_version;
} boot_decision_t;

aegis_status_t boot_select(const boot_ctx_t *ctx, boot_decision_t *decision);
aegis_status_t boot_confirm(const boot_ctx_t *ctx, uint8_t running_slot);
image_result_t boot_verify_slot(const boot_ctx_t *ctx, uint8_t slot, image_header_t *header);

#ifdef __cplusplus
}
#endif

#endif /* AEGIS_BOOT_H */

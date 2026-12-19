/**
 * @file update.h
 * @brief Download state machine for the inactive slot.
 */
#ifndef AEGIS_UPDATE_H
#define AEGIS_UPDATE_H

#include "aegis/boot.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Logical address of the application block; the slot mapping is hidden from the tester. */
#define UPDATE_DOWNLOAD_ADDRESS 0x00010000U
#define UPDATE_VERIFY_STEP_BYTES 8192U

typedef enum {
    UPDATE_IDLE = 0,
    UPDATE_ERASING,
    UPDATE_ERASED,
    UPDATE_DOWNLOADING,
    UPDATE_TRANSFERRED,
    UPDATE_VERIFYING,
    UPDATE_VERIFIED
} update_state_t;

typedef struct {
    const boot_ctx_t *boot;
    update_state_t state;
    uint8_t target;
    uint32_t erase_offset;
    uint32_t expected_size;
    uint32_t received;
    uint32_t programmed;
    uint8_t residue[AEGIS_PHRASE_SIZE];
    uint32_t residue_length;
    image_verifier_t verifier;
} update_t;

void update_init(update_t *update, const boot_ctx_t *boot);
void update_abort(update_t *update);
aegis_status_t update_erase_start(update_t *update);
aegis_status_t update_erase_step(update_t *update);
aegis_status_t update_download_begin(update_t *update, uint32_t address, uint32_t size);
aegis_status_t update_download_write(update_t *update, const uint8_t *data, uint32_t length);
aegis_status_t update_download_finish(update_t *update);
image_result_t update_verify_start(update_t *update);
image_result_t update_verify_step(update_t *update);
image_result_t update_activate(update_t *update);

#ifdef __cplusplus
}
#endif

#endif /* AEGIS_UPDATE_H */

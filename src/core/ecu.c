/**
 * @file ecu.c
 * @brief ECU runtime: reset behaviour, application simulation and heartbeat.
 */
#include "ecu_internal.h"

#include <string.h>

#include "aegis/byteorder.h"

/* The simulated application is described by the first bytes of its payload. */
#define APP_DESCRIPTOR_SIZE 5U
#define APP_MAGIC_SIZE 4U
#define APP_BEHAVIOUR_CRASH 0x01U

void ecu_emit(ecu_t *ecu, ecu_event_type_t type, uint8_t slot, uint8_t detail, uint32_t version)
{
    const ecu_event_t event = {.type = type, .slot = slot, .detail = detail, .version = version};

    if (ecu->cfg.on_event != NULL) {
        ecu->cfg.on_event(ecu->cfg.event_ctx, &event);
    }
}

void ecu_record_dtc(ecu_t *ecu, uint8_t dtc)
{
    if (ecu->dtc_setting_on && (dtc < DTC_COUNT)) {
        boot_record_t record = ecu->nvm.current;
        record.dtc_status[dtc] = DTC_STATUS_FAILED_CONFIRMED;
        (void)nvm_commit(&ecu->nvm, &record);
    }
}

/* Stands in for jumping to the application: false models a crash and watchdog reset. */
static bool application_starts(const ecu_t *ecu, uint8_t slot)
{
    static const uint8_t app_magic[APP_MAGIC_SIZE] = {(uint8_t)'A', (uint8_t)'P', (uint8_t)'P',
                                                      (uint8_t)'D'};
    const flash_dev_t *flash = ecu->cfg.flash;
    uint8_t descriptor[APP_DESCRIPTOR_SIZE];

    if (flash->read(flash->ctx, aegis_slot_address(&ecu->cfg.layout, slot) + IMAGE_HEADER_SIZE,
                    descriptor, APP_DESCRIPTOR_SIZE) != AEGIS_OK) {
        return false;
    }
    if (memcmp(descriptor, app_magic, APP_MAGIC_SIZE) != 0) {
        return true;
    }
    return descriptor[4] != APP_BEHAVIOUR_CRASH;
}

static bool link_send(void *ctx, const uint8_t *data, size_t length, uint64_t now_us)
{
    ecu_t *ecu = ctx;

    return isotp_send(&ecu->isotp, data, length, now_us);
}

static bool is_unlocked(void *ctx)
{
    const ecu_t *ecu = ctx;

    return ecu->secacc.unlocked;
}

static void session_changed(void *ctx, uint8_t session, bool timed_out)
{
    ecu_t *ecu = ctx;

    /* Every session transition relocks security and abandons a download. */
    secacc_lock(&ecu->secacc);
    update_abort(&ecu->update);
    ecu->fingerprint_written = false;
    if (session == UDS_SESSION_DEFAULT) {
        ecu->tx_enabled = true;
        ecu->dtc_setting_on = true;
    }
    if (timed_out) {
        ecu_emit(ecu, ECU_EVENT_SESSION_TIMEOUT, AEGIS_SLOT_NONE, 0U, 0U);
        if (ecu->mode == ECU_MODE_BOOTLOADER) {
            ecu->reset_requested = true;
        }
    }
}

static boot_decision_t boot_until_stable(ecu_t *ecu)
{
    boot_decision_t decision = {.reason = BOOT_REASON_NO_VALID_APPLICATION,
                                .slot = AEGIS_SLOT_NONE};
    bool settled = false;

    /* Each failed start-up is a watchdog reset; the trial counter bounds the loop. */
    for (uint32_t failures = 0U; !settled && (failures < ECU_MAX_STARTUP_FAILURES); failures++) {
        if (boot_select(&ecu->boot, &decision) != AEGIS_OK) {
            decision.slot = AEGIS_SLOT_NONE;
            decision.reason = BOOT_REASON_NO_VALID_APPLICATION;
            settled = true;
        } else {
            if (decision.rolled_back) {
                ecu_emit(ecu, ECU_EVENT_ROLLBACK, decision.slot, 0U, decision.sw_version);
            }
            if (decision.slot == AEGIS_SLOT_NONE) {
                settled = true;
            } else {
                ecu_emit(ecu, ECU_EVENT_BOOT_APPLICATION, decision.slot, (uint8_t)decision.reason,
                         decision.sw_version);
                settled = application_starts(ecu, decision.slot);
                if (!settled) {
                    ecu_emit(ecu, ECU_EVENT_APP_CRASH, decision.slot, 0U, decision.sw_version);
                }
            }
        }
    }
    if (!settled) {
        decision.slot = AEGIS_SLOT_NONE; /* too many failed starts: recovery in the bootloader */
        decision.reason = BOOT_REASON_NO_VALID_APPLICATION;
    }
    return decision;
}

/* A reset: every piece of RAM state is rebuilt from flash. */
static aegis_status_t start(ecu_t *ecu, uint64_t now_us)
{
    const aegis_status_t status = nvm_mount(&ecu->nvm, ecu->cfg.flash);
    if (status != AEGIS_OK) {
        return status;
    }
    ecu->boot = (boot_ctx_t){
        .flash = ecu->cfg.flash,
        .layout = &ecu->cfg.layout,
        .hw_id = ecu->provisioning.hw_id,
        .public_key = ecu->provisioning.public_key,
        .nvm = &ecu->nvm,
    };
    ecu->tx_enabled = true;
    ecu->dtc_setting_on = true;
    ecu->fingerprint_written = false;
    ecu->reset_requested = false;
    ecu->confirm_pending = false;

    const boot_decision_t decision = boot_until_stable(ecu);

    ecu->mode = (decision.slot == AEGIS_SLOT_NONE) ? ECU_MODE_BOOTLOADER : ECU_MODE_APPLICATION;
    ecu->running_slot = decision.slot;
    ecu->running_version = (decision.slot == AEGIS_SLOT_NONE) ? 0U : decision.sw_version;

    secacc_init(&ecu->secacc, ecu->provisioning.sa_key, ecu->cfg.rng, ecu->cfg.rng_ctx, &ecu->nvm,
                ecu->cfg.security_delay_us, now_us);
    update_init(&ecu->update, &ecu->boot);

    uds_config_t uds_config = {
        .ctx = ecu,
        .send = link_send,
        .is_unlocked = is_unlocked,
        .on_session_change = session_changed,
    };
    uds_config.services = diag_service_table(&uds_config.service_count);
    uds_server_init(&ecu->uds, &uds_config);

    isotp_config_t link_config;
    isotp_default_config(&link_config, ECU_RESPONSE_ID, ECU_REQUEST_ID, ECU_FUNCTIONAL_ID);
    link_config.tx_dl = ecu->cfg.tx_dl;
    isotp_init(&ecu->isotp, &link_config, &ecu->cfg.can);

    if ((decision.slot != AEGIS_SLOT_NONE) && (decision.reason == BOOT_REASON_TRIAL)) {
        ecu->confirm_pending = true;
        ecu->confirm_at_us = now_us + ECU_CONFIRM_DELAY_US;
    }
    ecu->heartbeat_at_us = now_us;
    if (ecu->mode == ECU_MODE_BOOTLOADER) {
        ecu_emit(ecu, ECU_EVENT_BOOT_BOOTLOADER, AEGIS_SLOT_NONE, (uint8_t)decision.reason, 0U);
    }
    if (decision.reason == BOOT_REASON_PROGRAMMING_REQUEST) {
        /* Answer the DiagnosticSessionControl that the application left pending. */
        uint8_t response[DIAG_SESSION_RESPONSE_LENGTH];
        uds_server_enter_session(&ecu->uds, UDS_SESSION_PROGRAMMING, now_us);
        diag_session_response(response, UDS_SESSION_PROGRAMMING);
        (void)isotp_send(&ecu->isotp, response, sizeof(response), now_us);
    }
    return AEGIS_OK;
}

aegis_status_t ecu_power_on(ecu_t *ecu, const ecu_config_t *cfg, uint64_t now_us)
{
    (void)memset(ecu, 0, sizeof(*ecu));
    ecu->cfg = *cfg;
    if (!aegis_layout_valid(&cfg->layout) || (aegis_flash_size(&cfg->layout) > cfg->flash->size) ||
        ((cfg->tx_dl != CAN_CLASSIC_DLEN) && (cfg->tx_dl != CAN_FD_DLEN))) {
        return AEGIS_ERR_PARAM;
    }
    const aegis_status_t status = provisioning_read(cfg->flash, &ecu->provisioning);
    if (status != AEGIS_OK) {
        return status;
    }
    return start(ecu, now_us);
}

void ecu_on_can_frame(ecu_t *ecu, const can_frame_t *frame, uint64_t now_us)
{
    const uint8_t *data = NULL;
    size_t length = 0U;
    isotp_addressing_t addressing = ISOTP_PHYSICAL;

    isotp_on_frame(&ecu->isotp, frame, now_us);
    if (isotp_receive(&ecu->isotp, &data, &length, &addressing)) {
        uds_server_on_request(&ecu->uds, data, length,
                              (addressing == ISOTP_FUNCTIONAL) ? UDS_FUNCTIONAL : UDS_PHYSICAL,
                              now_us);
    }
}

static void send_heartbeat(ecu_t *ecu, uint64_t now_us)
{
    if (!ecu->tx_enabled || (now_us < ecu->heartbeat_at_us)) {
        return;
    }
    ecu->heartbeat_at_us = now_us + ECU_HEARTBEAT_PERIOD_US;

    can_frame_t frame = {.id = ECU_HEARTBEAT_ID, .len = CAN_CLASSIC_DLEN, .fd = false};
    frame.data[0] = 0x01U; /* layout version */
    frame.data[1] = ecu->heartbeat_counter;
    ecu->heartbeat_counter = (uint8_t)(ecu->heartbeat_counter + 1U);
    frame.data[2] = (uint8_t)((ecu->running_version >> 16U) & 0xFFU);
    frame.data[3] = (uint8_t)((ecu->running_version >> 8U) & 0xFFU);
    frame.data[4] = (uint8_t)(ecu->running_version & 0xFFU);
    frame.data[5] = ecu->running_slot;
    frame.data[6] = (ecu->nvm.current.trial_slot == ecu->running_slot) ? 1U : 0U;
    (void)ecu->cfg.can.send(ecu->cfg.can.ctx, &frame);
}

void ecu_poll(ecu_t *ecu, uint64_t now_us)
{
    isotp_poll(&ecu->isotp, now_us);
    uds_server_poll(&ecu->uds, now_us);

    if (ecu->reset_requested && isotp_tx_idle(&ecu->isotp)) {
        ecu_emit(ecu, ECU_EVENT_RESET, AEGIS_SLOT_NONE, 0U, 0U);
        (void)start(ecu, now_us);
        return;
    }
    if (ecu->mode == ECU_MODE_APPLICATION) {
        if (ecu->confirm_pending && (now_us >= ecu->confirm_at_us)) {
            ecu->confirm_pending = false;
            if (boot_confirm(&ecu->boot, ecu->running_slot) == AEGIS_OK) {
                ecu_emit(ecu, ECU_EVENT_CONFIRMED, ecu->running_slot, 0U, ecu->running_version);
            }
        }
        send_heartbeat(ecu, now_us);
    }
}

bool ecu_has_pending_work(const ecu_t *ecu)
{
    return uds_server_busy(&ecu->uds) || ecu->reset_requested ||
           ((ecu->isotp.tx_state == ISOTP_TX_SENDING) && (ecu->isotp.tx_st_min_us == 0U));
}

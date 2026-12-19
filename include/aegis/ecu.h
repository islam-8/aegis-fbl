/**
 * @file ecu.h
 * @brief The ECU: boot manager, transport, diagnostics and a simulated
 *        application, driven by CAN frames and a monotonic clock.
 */
#ifndef AEGIS_ECU_H
#define AEGIS_ECU_H

#include "aegis/isotp.h"
#include "aegis/provisioning.h"
#include "aegis/secacc.h"
#include "aegis/uds.h"
#include "aegis/update.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ECU_REQUEST_ID 0x7E0U
#define ECU_RESPONSE_ID 0x7E8U
#define ECU_FUNCTIONAL_ID 0x7DFU
#define ECU_HEARTBEAT_ID 0x3A0U
#define ECU_HEARTBEAT_PERIOD_US 100000ULL
#define ECU_CONFIRM_DELAY_US 300000ULL
#define ECU_MAX_STARTUP_FAILURES 8U
#define ECU_DEFAULT_SECURITY_DELAY_US 10000000ULL
#define ECU_BOOT_SOFTWARE_ID "AEGIS-FBL 1.0.0"

typedef enum { ECU_MODE_BOOTLOADER = 0, ECU_MODE_APPLICATION = 1 } ecu_mode_t;

typedef enum {
    ECU_EVENT_BOOT_APPLICATION = 0, /**< detail = boot_reason_t */
    ECU_EVENT_BOOT_BOOTLOADER,      /**< detail = boot_reason_t */
    ECU_EVENT_APP_CRASH,
    ECU_EVENT_ROLLBACK,
    ECU_EVENT_CONFIRMED,
    ECU_EVENT_RESET,
    ECU_EVENT_SESSION_TIMEOUT,
    ECU_EVENT_VERIFY_RESULT, /**< detail = image_result_t */
    ECU_EVENT_ACTIVATED,
    ECU_EVENT_SECURITY_LOCKOUT
} ecu_event_type_t;

typedef struct {
    ecu_event_type_t type;
    uint8_t slot;
    uint8_t detail;
    uint32_t version;
} ecu_event_t;

typedef struct {
    const flash_dev_t *flash;
    aegis_layout_t layout;
    can_if_t can;
    aegis_rng_t rng;
    void *rng_ctx;
    void (*on_event)(void *ctx, const ecu_event_t *event);
    void *event_ctx;
    uint64_t security_delay_us;
    uint8_t tx_dl; /**< 8 for classic CAN responses, 64 for CAN FD. */
} ecu_config_t;

typedef struct {
    ecu_config_t cfg;
    provisioning_t provisioning;
    nvm_t nvm;
    boot_ctx_t boot;
    update_t update;
    secacc_t secacc;
    uds_server_t uds;
    isotp_link_t isotp;
    ecu_mode_t mode;
    uint8_t running_slot;
    uint32_t running_version;
    bool confirm_pending;
    uint64_t confirm_at_us;
    uint64_t heartbeat_at_us;
    uint8_t heartbeat_counter;
    bool tx_enabled;
    bool dtc_setting_on;
    bool fingerprint_written;
    bool reset_requested;
    uint8_t next_block;
    bool block_accepted;
} ecu_t;

aegis_status_t ecu_power_on(ecu_t *ecu, const ecu_config_t *cfg, uint64_t now_us);
void ecu_on_can_frame(ecu_t *ecu, const can_frame_t *frame, uint64_t now_us);
void ecu_poll(ecu_t *ecu, uint64_t now_us);
/** True while cooperative work should be scheduled without delay. */
bool ecu_has_pending_work(const ecu_t *ecu);

#ifdef __cplusplus
}
#endif

#endif /* AEGIS_ECU_H */

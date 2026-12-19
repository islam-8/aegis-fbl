/**
 * @file isotp.h
 * @brief ISO 15765-2 transport protocol, normal 11-bit addressing, CAN and CAN FD.
 */
#ifndef AEGIS_ISOTP_H
#define AEGIS_ISOTP_H

#include "aegis/can.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ISOTP_MAX_PAYLOAD 4095U

typedef enum { ISOTP_PHYSICAL = 0, ISOTP_FUNCTIONAL } isotp_addressing_t;

typedef enum {
    ISOTP_NO_ERROR = 0,
    ISOTP_ERR_TIMEOUT_BS,
    ISOTP_ERR_TIMEOUT_CR,
    ISOTP_ERR_WRONG_SN,
    ISOTP_ERR_OVERFLOW,
    ISOTP_ERR_WAIT_LIMIT,
    ISOTP_ERR_INVALID_FS,
    ISOTP_ERR_SEND
} isotp_error_t;

typedef struct {
    uint32_t tx_id;
    uint32_t rx_physical_id;
    uint32_t rx_functional_id;
    uint8_t tx_dl;      /**< 8 (classic) or 64 (CAN FD). */
    uint8_t block_size; /**< BlockSize advertised in our FlowControl. */
    uint8_t st_min;     /**< STmin advertised in our FlowControl (raw encoding). */
    uint8_t padding;
    uint32_t n_bs_us;
    uint32_t n_cr_us;
    uint8_t max_wait_frames;
} isotp_config_t;

typedef enum { ISOTP_RX_IDLE = 0, ISOTP_RX_RECEIVING } isotp_rx_state_t;
typedef enum { ISOTP_TX_IDLE = 0, ISOTP_TX_WAIT_FC, ISOTP_TX_SENDING } isotp_tx_state_t;

typedef struct {
    isotp_config_t cfg;
    can_if_t can;
    isotp_error_t last_error;

    isotp_rx_state_t rx_state;
    uint8_t rx_buf[ISOTP_MAX_PAYLOAD];
    uint32_t rx_expected;
    uint32_t rx_length;
    uint64_t rx_deadline_us;
    uint8_t rx_sn;
    uint8_t rx_block_count;
    uint8_t rx_dl;
    bool rx_ready;

    /* Functional single frames have their own mailbox so that a broadcast
     * TesterPresent never disturbs a segmented physical reception. */
    uint8_t functional_buf[CAN_FD_DLEN];
    uint32_t functional_length;
    bool functional_ready;

    isotp_tx_state_t tx_state;
    uint8_t tx_buf[ISOTP_MAX_PAYLOAD];
    uint32_t tx_length;
    uint32_t tx_offset;
    uint64_t tx_deadline_us;
    uint64_t tx_next_us;
    uint32_t tx_st_min_us;
    uint8_t tx_sn;
    uint8_t tx_block_size;
    uint8_t tx_block_left;
    uint8_t tx_wait_frames;
} isotp_link_t;

void isotp_default_config(isotp_config_t *cfg, uint32_t tx_id, uint32_t rx_physical_id,
                          uint32_t rx_functional_id);
void isotp_init(isotp_link_t *link, const isotp_config_t *cfg, const can_if_t *can);
void isotp_on_frame(isotp_link_t *link, const can_frame_t *frame, uint64_t now_us);
void isotp_poll(isotp_link_t *link, uint64_t now_us);
bool isotp_send(isotp_link_t *link, const uint8_t *data, size_t length, uint64_t now_us);
/** Hands out a completed message once. The pointer is valid until the next frame. */
bool isotp_receive(isotp_link_t *link, const uint8_t **data, size_t *length,
                   isotp_addressing_t *addressing);
bool isotp_tx_idle(const isotp_link_t *link);
uint32_t isotp_st_min_to_us(uint8_t st_min);

#ifdef __cplusplus
}
#endif

#endif /* AEGIS_ISOTP_H */

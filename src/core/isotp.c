/**
 * @file isotp.c
 * @brief ISO 15765-2 segmentation and reassembly.
 */
#include "aegis/isotp.h"

#include <string.h>

#include "aegis/byteorder.h"

#define PCI_SINGLE 0x0U
#define PCI_FIRST 0x1U
#define PCI_CONSECUTIVE 0x2U
#define PCI_FLOW_CONTROL 0x3U

#define FS_CONTINUE 0x0U
#define FS_WAIT 0x1U
#define FS_OVERFLOW 0x2U

#define SINGLE_FRAME_CLASSIC_MAX 7U
#define FIRST_FRAME_SHORT_MAX 4095U
#define MAX_FRAMES_PER_POLL 16U

void isotp_default_config(isotp_config_t *cfg, uint32_t tx_id, uint32_t rx_physical_id,
                          uint32_t rx_functional_id)
{
    (void)memset(cfg, 0, sizeof(*cfg));
    cfg->tx_id = tx_id;
    cfg->rx_physical_id = rx_physical_id;
    cfg->rx_functional_id = rx_functional_id;
    cfg->tx_dl = CAN_CLASSIC_DLEN;
    cfg->block_size = 8U;
    cfg->st_min = 0U;
    cfg->padding = 0xCCU;
    cfg->n_bs_us = 1000000U;
    cfg->n_cr_us = 1000000U;
    cfg->max_wait_frames = 10U;
}

void isotp_init(isotp_link_t *link, const isotp_config_t *cfg, const can_if_t *can)
{
    (void)memset(link, 0, sizeof(*link));
    link->cfg = *cfg;
    link->can = *can;
}

uint32_t isotp_st_min_to_us(uint8_t st_min)
{
    if (st_min <= 0x7FU) {
        return (uint32_t)st_min * 1000U;
    }
    if ((st_min >= 0xF1U) && (st_min <= 0xF9U)) {
        return ((uint32_t)st_min - 0xF0U) * 100U;
    }
    return 127000U; /* reserved values: assume the longest separation time */
}

/* CAN FD only allows certain data lengths above 8 bytes. */
static uint8_t frame_length_for(uint8_t used)
{
    static const uint8_t lengths[] = {8U, 12U, 16U, 20U, 24U, 32U, 48U, 64U};
    uint8_t length = CAN_FD_DLEN;

    for (size_t i = 0U; i < sizeof(lengths); i++) {
        if (used <= lengths[i]) {
            length = lengths[i];
            break;
        }
    }
    return length;
}

static bool send_pdu(isotp_link_t *link, const uint8_t *pdu, uint8_t used)
{
    can_frame_t frame;

    frame.id = link->cfg.tx_id;
    frame.fd = link->cfg.tx_dl > CAN_CLASSIC_DLEN;
    frame.len = frame_length_for(used);
    (void)memset(frame.data, (int)link->cfg.padding, sizeof(frame.data));
    (void)memcpy(frame.data, pdu, used);
    return link->can.send(link->can.ctx, &frame);
}

static void send_flow_control(isotp_link_t *link, uint8_t flow_status)
{
    const uint8_t pdu[3] = {(uint8_t)(0x30U | flow_status), link->cfg.block_size, link->cfg.st_min};

    if (!send_pdu(link, pdu, 3U)) {
        link->last_error = ISOTP_ERR_SEND;
    }
}

static void abort_transmission(isotp_link_t *link, isotp_error_t error)
{
    link->tx_state = ISOTP_TX_IDLE;
    link->last_error = error;
}

static void receive_single(isotp_link_t *link, const can_frame_t *frame,
                           isotp_addressing_t addressing)
{
    uint32_t length = (uint32_t)frame->data[0] & 0x0FU;
    uint32_t offset = 1U;

    if (frame->len > CAN_CLASSIC_DLEN) { /* CAN FD escape sequence */
        if (length != 0U) {
            return;
        }
        length = frame->data[1];
        offset = 2U;
    }
    if ((length == 0U) || (length > ((uint32_t)frame->len - offset))) {
        return;
    }
    if (addressing == ISOTP_FUNCTIONAL) {
        (void)memcpy(link->functional_buf, &frame->data[offset], length);
        link->functional_length = length;
        link->functional_ready = true;
        return;
    }
    link->rx_state = ISOTP_RX_IDLE; /* a new physical message ends a segmented one */
    (void)memcpy(link->rx_buf, &frame->data[offset], length);
    link->rx_length = length;
    link->rx_ready = true;
}

static void receive_first(isotp_link_t *link, const can_frame_t *frame, uint64_t now_us)
{
    if (frame->len < CAN_CLASSIC_DLEN) {
        return;
    }
    uint32_t length = (((uint32_t)frame->data[0] & 0x0FU) << 8U) | (uint32_t)frame->data[1];
    uint32_t offset = 2U;

    if (length == 0U) { /* 32-bit length escape */
        length = aegis_get_be32(&frame->data[2]);
        offset = 6U;
        if (length <= FIRST_FRAME_SHORT_MAX) {
            return;
        }
    }
    const uint32_t minimum =
        (frame->len == CAN_CLASSIC_DLEN) ? (uint32_t)CAN_CLASSIC_DLEN : ((uint32_t)frame->len - 1U);
    if (length < minimum) {
        return;
    }
    link->rx_state = ISOTP_RX_IDLE;
    link->rx_ready = false;
    if (length > ISOTP_MAX_PAYLOAD) {
        link->last_error = ISOTP_ERR_OVERFLOW;
        send_flow_control(link, FS_OVERFLOW);
        return;
    }
    const uint32_t first = (uint32_t)frame->len - offset;
    (void)memcpy(link->rx_buf, &frame->data[offset], first);
    link->rx_expected = length;
    link->rx_length = first;
    link->rx_sn = 1U;
    link->rx_block_count = 0U;
    link->rx_dl = frame->len;
    link->rx_state = ISOTP_RX_RECEIVING;
    link->rx_deadline_us = now_us + link->cfg.n_cr_us;
    send_flow_control(link, FS_CONTINUE);
}

static void receive_consecutive(isotp_link_t *link, const can_frame_t *frame, uint64_t now_us)
{
    if (link->rx_state != ISOTP_RX_RECEIVING) {
        return;
    }
    if (((uint32_t)frame->data[0] & 0x0FU) != link->rx_sn) {
        link->rx_state = ISOTP_RX_IDLE;
        link->last_error = ISOTP_ERR_WRONG_SN;
        return;
    }
    const uint32_t remaining = link->rx_expected - link->rx_length;
    const uint32_t capacity = (uint32_t)link->rx_dl - 1U;
    const uint32_t length = (remaining < capacity) ? remaining : capacity;
    if ((uint32_t)frame->len < (length + 1U)) {
        return; /* too short to be valid: ignored */
    }
    (void)memcpy(&link->rx_buf[link->rx_length], &frame->data[1], length);
    link->rx_length += length;
    link->rx_sn = (uint8_t)((link->rx_sn + 1U) & 0x0FU);
    if (link->rx_length >= link->rx_expected) {
        link->rx_state = ISOTP_RX_IDLE;
        link->rx_ready = true;
        return;
    }
    link->rx_deadline_us = now_us + link->cfg.n_cr_us;
    if (link->cfg.block_size != 0U) {
        link->rx_block_count++;
        if (link->rx_block_count >= link->cfg.block_size) {
            link->rx_block_count = 0U;
            send_flow_control(link, FS_CONTINUE);
        }
    }
}

static void receive_flow_control(isotp_link_t *link, const can_frame_t *frame, uint64_t now_us)
{
    if ((link->tx_state != ISOTP_TX_WAIT_FC) || (frame->len < 3U)) {
        return;
    }
    switch ((uint32_t)frame->data[0] & 0x0FU) {
    case FS_CONTINUE:
        link->tx_block_size = frame->data[1];
        link->tx_block_left = frame->data[1];
        link->tx_st_min_us = isotp_st_min_to_us(frame->data[2]);
        link->tx_next_us = now_us;
        link->tx_wait_frames = 0U;
        link->tx_state = ISOTP_TX_SENDING;
        break;
    case FS_WAIT:
        link->tx_wait_frames++;
        if (link->tx_wait_frames > link->cfg.max_wait_frames) {
            abort_transmission(link, ISOTP_ERR_WAIT_LIMIT);
        } else {
            link->tx_deadline_us = now_us + link->cfg.n_bs_us;
        }
        break;
    case FS_OVERFLOW:
        abort_transmission(link, ISOTP_ERR_OVERFLOW);
        break;
    default:
        abort_transmission(link, ISOTP_ERR_INVALID_FS);
        break;
    }
}

void isotp_on_frame(isotp_link_t *link, const can_frame_t *frame, uint64_t now_us)
{
    isotp_addressing_t addressing;

    if ((frame->len == 0U) || (frame->len > CAN_FD_DLEN) ||
        ((frame->len > CAN_CLASSIC_DLEN) && !frame->fd)) {
        return;
    }
    if (frame->id == link->cfg.rx_physical_id) {
        addressing = ISOTP_PHYSICAL;
    } else if (frame->id == link->cfg.rx_functional_id) {
        addressing = ISOTP_FUNCTIONAL;
    } else {
        return;
    }
    const uint32_t type = (uint32_t)frame->data[0] >> 4U;
    if ((addressing == ISOTP_FUNCTIONAL) && (type != PCI_SINGLE)) {
        return; /* functional addressing is single-frame only */
    }
    switch (type) {
    case PCI_SINGLE:
        receive_single(link, frame, addressing);
        break;
    case PCI_FIRST:
        receive_first(link, frame, now_us);
        break;
    case PCI_CONSECUTIVE:
        receive_consecutive(link, frame, now_us);
        break;
    case PCI_FLOW_CONTROL:
        receive_flow_control(link, frame, now_us);
        break;
    default:
        break; /* unknown protocol control information is ignored */
    }
}

static void send_consecutive(isotp_link_t *link, uint64_t now_us)
{
    uint8_t pdu[CAN_FD_DLEN];
    const uint32_t capacity = (uint32_t)link->cfg.tx_dl - 1U;
    uint32_t length = link->tx_length - link->tx_offset;

    if (length > capacity) {
        length = capacity;
    }
    pdu[0] = (uint8_t)(0x20U | link->tx_sn);
    (void)memcpy(&pdu[1], &link->tx_buf[link->tx_offset], length);
    if (!send_pdu(link, pdu, (uint8_t)(length + 1U))) {
        abort_transmission(link, ISOTP_ERR_SEND);
        return;
    }
    link->tx_offset += length;
    link->tx_sn = (uint8_t)((link->tx_sn + 1U) & 0x0FU);
    if (link->tx_offset >= link->tx_length) {
        link->tx_state = ISOTP_TX_IDLE;
        return;
    }
    link->tx_next_us = now_us + link->tx_st_min_us;
    if (link->tx_block_size != 0U) {
        link->tx_block_left--;
        if (link->tx_block_left == 0U) {
            link->tx_state = ISOTP_TX_WAIT_FC;
            link->tx_deadline_us = now_us + link->cfg.n_bs_us;
        }
    }
}

void isotp_poll(isotp_link_t *link, uint64_t now_us)
{
    if ((link->rx_state == ISOTP_RX_RECEIVING) && (now_us >= link->rx_deadline_us)) {
        link->rx_state = ISOTP_RX_IDLE;
        link->last_error = ISOTP_ERR_TIMEOUT_CR;
    }
    if ((link->tx_state == ISOTP_TX_WAIT_FC) && (now_us >= link->tx_deadline_us)) {
        abort_transmission(link, ISOTP_ERR_TIMEOUT_BS);
    }
    for (uint32_t sent = 0U; (sent < MAX_FRAMES_PER_POLL) && (link->tx_state == ISOTP_TX_SENDING) &&
                             (now_us >= link->tx_next_us);
         sent++) {
        send_consecutive(link, now_us);
    }
}

bool isotp_send(isotp_link_t *link, const uint8_t *data, size_t length, uint64_t now_us)
{
    uint8_t pdu[CAN_FD_DLEN];

    if ((link->tx_state != ISOTP_TX_IDLE) || (length == 0U) || (length > ISOTP_MAX_PAYLOAD)) {
        return false;
    }
    const uint32_t size = (uint32_t)length;

    if (size <= SINGLE_FRAME_CLASSIC_MAX) {
        pdu[0] = (uint8_t)size;
        (void)memcpy(&pdu[1], data, size);
        return send_pdu(link, pdu, (uint8_t)(size + 1U));
    }
    if ((link->cfg.tx_dl > CAN_CLASSIC_DLEN) && (size <= ((uint32_t)link->cfg.tx_dl - 2U))) {
        pdu[0] = 0U;
        pdu[1] = (uint8_t)size;
        (void)memcpy(&pdu[2], data, size);
        return send_pdu(link, pdu, (uint8_t)(size + 2U));
    }

    (void)memcpy(link->tx_buf, data, size);
    const uint32_t first = (uint32_t)link->cfg.tx_dl - 2U;
    pdu[0] = (uint8_t)(0x10U | (size >> 8U));
    pdu[1] = (uint8_t)(size & 0xFFU);
    (void)memcpy(&pdu[2], data, first);
    link->tx_length = size;
    link->tx_offset = first;
    link->tx_sn = 1U;
    link->tx_wait_frames = 0U;
    link->tx_deadline_us = now_us + link->cfg.n_bs_us;
    link->tx_state = ISOTP_TX_WAIT_FC; /* set before sending: the reply may be immediate */
    if (!send_pdu(link, pdu, link->cfg.tx_dl)) {
        abort_transmission(link, ISOTP_ERR_SEND);
        return false;
    }
    return true;
}

bool isotp_receive(isotp_link_t *link, const uint8_t **data, size_t *length,
                   isotp_addressing_t *addressing)
{
    if (link->functional_ready) {
        link->functional_ready = false;
        *data = link->functional_buf;
        *length = link->functional_length;
        *addressing = ISOTP_FUNCTIONAL;
        return true;
    }
    if (link->rx_ready) {
        link->rx_ready = false;
        *data = link->rx_buf;
        *length = link->rx_length;
        *addressing = ISOTP_PHYSICAL;
        return true;
    }
    return false;
}

bool isotp_tx_idle(const isotp_link_t *link)
{
    return link->tx_state == ISOTP_TX_IDLE;
}

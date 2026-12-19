#include "can_wire.h"

#include <string.h>

#ifndef CANFD_FDF
#define CANFD_FDF 0x04
#endif

size_t can_wire_encode(const can_frame_t *frame, struct canfd_frame *wire)
{
    const uint8_t limit = frame->fd ? CAN_FD_DLEN : CAN_CLASSIC_DLEN;
    const uint8_t length = (frame->len > limit) ? limit : frame->len;

    (void)memset(wire, 0, sizeof(*wire));
    wire->can_id = frame->id & CAN_SFF_MASK;
    wire->len = length;
    (void)memcpy(wire->data, frame->data, length);
    if (frame->fd) {
        wire->flags = CANFD_FDF;
        return CANFD_MTU;
    }
    return CAN_MTU;
}

bool can_wire_decode(const void *buffer, size_t length, can_frame_t *frame)
{
    struct canfd_frame wire;

    if ((length != CAN_MTU) && (length != CANFD_MTU)) {
        return false;
    }
    (void)memset(&wire, 0, sizeof(wire));
    (void)memcpy(&wire, buffer, length);
    const bool fd = length == CANFD_MTU;
    if (((wire.can_id & (CAN_EFF_FLAG | CAN_RTR_FLAG | CAN_ERR_FLAG)) != 0U) ||
        (wire.len > (fd ? CAN_FD_DLEN : CAN_CLASSIC_DLEN))) {
        return false;
    }
    (void)memset(frame, 0, sizeof(*frame));
    frame->id = wire.can_id;
    frame->len = wire.len;
    frame->fd = fd;
    (void)memcpy(frame->data, wire.data, wire.len);
    return true;
}

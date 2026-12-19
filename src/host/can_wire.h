/**
 * @file can_wire.h
 * @brief Conversion to and from the Linux SocketCAN frame layouts.
 */
#ifndef AEGIS_HOST_CAN_WIRE_H
#define AEGIS_HOST_CAN_WIRE_H

#include <linux/can.h>

#include "aegis/can.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Returns CAN_MTU (classic) or CANFD_MTU, the number of bytes to transmit. */
size_t can_wire_encode(const can_frame_t *frame, struct canfd_frame *wire);
/** Accepts CAN_MTU or CANFD_MTU sized buffers holding 11-bit data frames. */
bool can_wire_decode(const void *buffer, size_t length, can_frame_t *frame);

#ifdef __cplusplus
}
#endif

#endif /* AEGIS_HOST_CAN_WIRE_H */

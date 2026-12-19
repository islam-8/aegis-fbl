/**
 * @file vbus.h
 * @brief CAN bus access for the virtual ECU (ADR-0006).
 *
 * "unix:<path>"       broadcast bus over an AF_UNIX SOCK_SEQPACKET socket; needs
 *                     neither root nor kernel modules.
 * "socketcan:<iface>" Linux SocketCAN (vcan or a real interface).
 * Both transports carry the Linux struct can_frame / canfd_frame layouts.
 */
#ifndef AEGIS_HOST_VBUS_H
#define AEGIS_HOST_VBUS_H

#include "aegis/can.h"

#ifdef __cplusplus
extern "C" {
#endif

#define VBUS_MAX_CLIENTS 4

typedef struct {
    int can_fd;    /**< SocketCAN socket, or -1. */
    int listen_fd; /**< Unix listening socket, or -1. */
    int clients[VBUS_MAX_CLIENTS];
    char path[108];
} vbus_t;

bool vbus_open(vbus_t *bus, const char *spec);
/** Signature matches can_if_t::send; ctx is the vbus_t. */
bool vbus_send(void *ctx, const can_frame_t *frame);
/** 1: frame received, 0: nothing within timeout, -1: unrecoverable error. */
int vbus_receive(vbus_t *bus, can_frame_t *frame, int timeout_ms);
void vbus_close(vbus_t *bus);

#ifdef __cplusplus
}
#endif

#endif /* AEGIS_HOST_VBUS_H */

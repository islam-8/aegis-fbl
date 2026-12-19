/**
 * @file can.h
 * @brief Minimal CAN / CAN FD interface consumed by the transport layer.
 */
#ifndef AEGIS_CAN_H
#define AEGIS_CAN_H

#include "aegis/types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CAN_CLASSIC_DLEN 8U
#define CAN_FD_DLEN 64U

typedef struct {
    uint32_t id; /**< 11-bit identifier. */
    uint8_t len; /**< Data length in bytes. */
    bool fd;
    uint8_t data[CAN_FD_DLEN];
} can_frame_t;

typedef struct {
    bool (*send)(void *ctx, const can_frame_t *frame);
    void *ctx;
} can_if_t;

#ifdef __cplusplus
}
#endif

#endif /* AEGIS_CAN_H */

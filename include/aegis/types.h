/**
 * @file types.h
 * @brief Status codes and constants shared by all bootloader modules.
 */
#ifndef AEGIS_TYPES_H
#define AEGIS_TYPES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    AEGIS_OK = 0,
    AEGIS_PENDING,    /**< Cooperative operation needs more steps. */
    AEGIS_ERR_PARAM,  /**< Argument outside its allowed range. */
    AEGIS_ERR_STATE,  /**< Operation not allowed in the current state. */
    AEGIS_ERR_FLASH,  /**< Flash driver reported a failure. */
    AEGIS_ERR_CORRUPT /**< Stored data failed its integrity check. */
} aegis_status_t;

#define AEGIS_SLOT_A 0U
#define AEGIS_SLOT_B 1U
#define AEGIS_SLOT_COUNT 2U
#define AEGIS_SLOT_NONE 0xFFU

#ifdef __cplusplus
}
#endif

#endif /* AEGIS_TYPES_H */

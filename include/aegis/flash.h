/**
 * @file flash.h
 * @brief Flash driver interface (dependency-injected; see ADR-0001).
 *
 * Semantics follow automotive NOR flash with ECC: erase works on whole sectors,
 * programming works on 8-byte phrases, and a phrase may be programmed only once
 * after an erase.
 */
#ifndef AEGIS_FLASH_H
#define AEGIS_FLASH_H

#include "aegis/types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define AEGIS_SECTOR_SIZE 4096U
#define AEGIS_PHRASE_SIZE 8U

typedef struct {
    aegis_status_t (*erase_sector)(void *ctx, uint32_t address);
    aegis_status_t (*program)(void *ctx, uint32_t address, const uint8_t *data, uint32_t length);
    aegis_status_t (*read)(void *ctx, uint32_t address, uint8_t *data, uint32_t length);
    void *ctx;
    uint32_t size;
} flash_dev_t;

#ifdef __cplusplus
}
#endif

#endif /* AEGIS_FLASH_H */

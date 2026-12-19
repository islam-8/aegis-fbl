/**
 * @file layout.h
 * @brief Flash memory map.
 *
 *   0x0000  provisioning sector (write-once identity and trust anchors)
 *   0x1000  boot journal, sector 0
 *   0x2000  boot journal, sector 1
 *   0x3000  application slot A, followed by application slot B
 */
#ifndef AEGIS_LAYOUT_H
#define AEGIS_LAYOUT_H

#include "aegis/flash.h"

#ifdef __cplusplus
extern "C" {
#endif

#define AEGIS_PROVISIONING_ADDR 0x0000U
#define AEGIS_JOURNAL_ADDR 0x1000U
#define AEGIS_SLOT_BASE_ADDR 0x3000U
#define AEGIS_MAX_SLOT_SIZE 0x100000U

typedef struct {
    uint32_t slot_size; /**< Bytes per application slot, multiple of the sector size. */
} aegis_layout_t;

static inline bool aegis_layout_valid(const aegis_layout_t *layout)
{
    return (layout->slot_size >= AEGIS_SECTOR_SIZE) && (layout->slot_size <= AEGIS_MAX_SLOT_SIZE) &&
           ((layout->slot_size % AEGIS_SECTOR_SIZE) == 0U);
}

static inline uint32_t aegis_slot_address(const aegis_layout_t *layout, uint8_t slot)
{
    return AEGIS_SLOT_BASE_ADDR + ((uint32_t)slot * layout->slot_size);
}

static inline uint32_t aegis_flash_size(const aegis_layout_t *layout)
{
    return AEGIS_SLOT_BASE_ADDR + (AEGIS_SLOT_COUNT * layout->slot_size);
}

#ifdef __cplusplus
}
#endif

#endif /* AEGIS_LAYOUT_H */

/**
 * @file flash_sim.h
 * @brief NOR flash model with ECC phrase rules and power-cut fault injection.
 */
#ifndef AEGIS_HOST_FLASH_SIM_H
#define AEGIS_HOST_FLASH_SIM_H

#include "aegis/flash.h"

#ifdef __cplusplus
extern "C" {
#endif

#define FLASH_SIM_UNLIMITED (-1)

typedef struct {
    uint8_t *memory;
    uint32_t size;
    int64_t power_budget; /**< Operations left before power is cut; negative = never. */
    uint64_t operations;  /**< Completed phrase programs and sector erases. */
    bool power_lost;
    int fd;          /**< Backing file, or -1 for RAM. */
    flash_dev_t dev; /**< Refers back to this struct: do not copy or move. */
} flash_sim_t;

/** Wraps a caller-provided buffer; its contents are preserved. */
void flash_sim_init(flash_sim_t *sim, uint8_t *memory, uint32_t size);
/** Maps a flash image file. create_size > 0 creates an erased image of that size. */
bool flash_sim_open(flash_sim_t *sim, const char *path, uint32_t create_size);
void flash_sim_close(flash_sim_t *sim);
/** The operation after the next `operations` ones is torn and power is lost. */
void flash_sim_set_power_budget(flash_sim_t *sim, int64_t operations);
void flash_sim_restore_power(flash_sim_t *sim);

#ifdef __cplusplus
}
#endif

#endif /* AEGIS_HOST_FLASH_SIM_H */

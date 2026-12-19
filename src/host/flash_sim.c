#include "flash_sim.h"

#include <fcntl.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define ERASED_BYTE 0xFFU

static bool range_valid(const flash_sim_t *sim, uint32_t address, uint32_t length)
{
    return (length <= sim->size) && (address <= (sim->size - length));
}

static bool consume_power(flash_sim_t *sim)
{
    if (sim->power_budget == 0) {
        return false;
    }
    if (sim->power_budget > 0) {
        sim->power_budget--;
    }
    return true;
}

static aegis_status_t sim_erase(void *ctx, uint32_t address)
{
    flash_sim_t *sim = ctx;

    if (sim->power_lost) {
        return AEGIS_ERR_FLASH;
    }
    if (((address % AEGIS_SECTOR_SIZE) != 0U) || !range_valid(sim, address, AEGIS_SECTOR_SIZE)) {
        return AEGIS_ERR_PARAM;
    }
    if (!consume_power(sim)) {
        (void)memset(&sim->memory[address], (int)ERASED_BYTE, AEGIS_SECTOR_SIZE / 2U);
        sim->power_lost = true; /* torn erase: only half of the sector was cleared */
        return AEGIS_ERR_FLASH;
    }
    (void)memset(&sim->memory[address], (int)ERASED_BYTE, AEGIS_SECTOR_SIZE);
    sim->operations++;
    return AEGIS_OK;
}

static aegis_status_t sim_program(void *ctx, uint32_t address, const uint8_t *data, uint32_t length)
{
    flash_sim_t *sim = ctx;

    if (sim->power_lost) {
        return AEGIS_ERR_FLASH;
    }
    if ((length == 0U) || ((address % AEGIS_PHRASE_SIZE) != 0U) ||
        ((length % AEGIS_PHRASE_SIZE) != 0U) || !range_valid(sim, address, length)) {
        return AEGIS_ERR_PARAM;
    }
    for (uint32_t offset = 0U; offset < length; offset += AEGIS_PHRASE_SIZE) {
        uint8_t *cell = &sim->memory[address + offset];
        for (uint32_t i = 0U; i < AEGIS_PHRASE_SIZE; i++) {
            if (cell[i] != ERASED_BYTE) {
                return AEGIS_ERR_FLASH; /* ECC flash: a phrase is programmed only once */
            }
        }
        if (!consume_power(sim)) {
            (void)memcpy(cell, &data[offset], AEGIS_PHRASE_SIZE / 2U); /* torn phrase */
            sim->power_lost = true;
            return AEGIS_ERR_FLASH;
        }
        (void)memcpy(cell, &data[offset], AEGIS_PHRASE_SIZE);
        sim->operations++;
    }
    return AEGIS_OK;
}

static aegis_status_t sim_read(void *ctx, uint32_t address, uint8_t *data, uint32_t length)
{
    const flash_sim_t *sim = ctx;

    if (sim->power_lost) {
        return AEGIS_ERR_FLASH;
    }
    if (!range_valid(sim, address, length)) {
        return AEGIS_ERR_PARAM;
    }
    (void)memcpy(data, &sim->memory[address], length);
    return AEGIS_OK;
}

void flash_sim_init(flash_sim_t *sim, uint8_t *memory, uint32_t size)
{
    (void)memset(sim, 0, sizeof(*sim));
    sim->memory = memory;
    sim->size = size;
    sim->power_budget = FLASH_SIM_UNLIMITED;
    sim->fd = -1;
    sim->dev = (flash_dev_t){
        .erase_sector = sim_erase,
        .program = sim_program,
        .read = sim_read,
        .ctx = sim,
        .size = size,
    };
}

bool flash_sim_open(flash_sim_t *sim, const char *path, uint32_t create_size)
{
    struct stat info;
    const int flags = (create_size > 0U) ? (O_RDWR | O_CREAT | O_TRUNC) : O_RDWR;
    const int fd = open(path, flags | O_CLOEXEC, 0600);

    if (fd < 0) {
        return false;
    }
    if (((create_size > 0U) && (ftruncate(fd, (off_t)create_size) != 0)) ||
        (fstat(fd, &info) != 0) || (info.st_size <= 0) || (info.st_size > (off_t)UINT32_MAX)) {
        (void)close(fd);
        return false;
    }
    void *memory = mmap(NULL, (size_t)info.st_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (memory == MAP_FAILED) {
        (void)close(fd);
        return false;
    }
    flash_sim_init(sim, memory, (uint32_t)info.st_size);
    sim->fd = fd;
    if (create_size > 0U) {
        (void)memset(memory, (int)ERASED_BYTE, create_size);
    }
    return true;
}

void flash_sim_close(flash_sim_t *sim)
{
    if (sim->fd >= 0) {
        (void)msync(sim->memory, sim->size, MS_SYNC);
        (void)munmap(sim->memory, sim->size);
        (void)close(sim->fd);
        sim->fd = -1;
        sim->memory = NULL;
    }
}

void flash_sim_set_power_budget(flash_sim_t *sim, int64_t operations)
{
    sim->power_budget = operations;
}

void flash_sim_restore_power(flash_sim_t *sim)
{
    sim->power_lost = false;
    sim->power_budget = FLASH_SIM_UNLIMITED;
}

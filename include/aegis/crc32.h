/**
 * @file crc32.h
 * @brief CRC-32 (IEEE 802.3, reflected) used to detect torn flash writes.
 */
#ifndef AEGIS_CRC32_H
#define AEGIS_CRC32_H

#include "aegis/types.h"

#ifdef __cplusplus
extern "C" {
#endif

uint32_t aegis_crc32(const uint8_t *data, size_t length);

#ifdef __cplusplus
}
#endif

#endif /* AEGIS_CRC32_H */

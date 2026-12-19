#include "aegis/crc32.h"

#define CRC32_REFLECTED_POLYNOMIAL 0xEDB88320U

uint32_t aegis_crc32(const uint8_t *data, size_t length)
{
    uint32_t crc = 0xFFFFFFFFU;

    for (size_t i = 0U; i < length; i++) {
        crc ^= (uint32_t)data[i];
        for (uint32_t bit = 0U; bit < 8U; bit++) {
            const uint32_t mask = 0U - (crc & 1U);
            crc = (crc >> 1U) ^ (CRC32_REFLECTED_POLYNOMIAL & mask);
        }
    }
    return ~crc;
}

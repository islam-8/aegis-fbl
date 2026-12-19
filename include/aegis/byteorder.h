/**
 * @file byteorder.h
 * @brief Explicit serialisation helpers (no struct overlays on wire or flash data).
 */
#ifndef AEGIS_BYTEORDER_H
#define AEGIS_BYTEORDER_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

static inline uint16_t aegis_get_le16(const uint8_t *p)
{
    return (uint16_t)((uint32_t)p[0] | ((uint32_t)p[1] << 8U));
}

static inline uint32_t aegis_get_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8U) | ((uint32_t)p[2] << 16U) |
           ((uint32_t)p[3] << 24U);
}

static inline void aegis_put_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)(v >> 8U);
}

static inline void aegis_put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8U) & 0xFFU);
    p[2] = (uint8_t)((v >> 16U) & 0xFFU);
    p[3] = (uint8_t)(v >> 24U);
}

static inline uint16_t aegis_get_be16(const uint8_t *p)
{
    return (uint16_t)(((uint32_t)p[0] << 8U) | (uint32_t)p[1]);
}

static inline uint32_t aegis_get_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24U) | ((uint32_t)p[1] << 16U) | ((uint32_t)p[2] << 8U) |
           (uint32_t)p[3];
}

static inline void aegis_put_be16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8U);
    p[1] = (uint8_t)(v & 0xFFU);
}

static inline void aegis_put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24U);
    p[1] = (uint8_t)((v >> 16U) & 0xFFU);
    p[2] = (uint8_t)((v >> 8U) & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

#ifdef __cplusplus
}
#endif

#endif /* AEGIS_BYTEORDER_H */

/**
 * @file provisioning.h
 * @brief Write-once ECU identity and trust anchors, written at the factory.
 */
#ifndef AEGIS_PROVISIONING_H
#define AEGIS_PROVISIONING_H

#include "aegis/crypto.h"
#include "aegis/layout.h"

#ifdef __cplusplus
extern "C" {
#endif

#define AEGIS_SERIAL_LENGTH 16U
#define AEGIS_VIN_LENGTH 17U
#define AEGIS_SA_KEY_SIZE 32U

typedef struct {
    uint32_t hw_id;
    uint8_t serial[AEGIS_SERIAL_LENGTH];
    uint8_t vin[AEGIS_VIN_LENGTH];
    uint8_t public_key[CRYPTO_P256_PUBKEY_SIZE];
    uint8_t sa_key[AEGIS_SA_KEY_SIZE]; /**< Per-ECU SecurityAccess key. */
} provisioning_t;

aegis_status_t provisioning_write(const flash_dev_t *flash, const provisioning_t *data);
aegis_status_t provisioning_read(const flash_dev_t *flash, provisioning_t *data);

#ifdef __cplusplus
}
#endif

#endif /* AEGIS_PROVISIONING_H */

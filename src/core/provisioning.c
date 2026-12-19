#include "aegis/provisioning.h"

#include <string.h>

#include "aegis/byteorder.h"
#include "aegis/crc32.h"

#define PROV_MAGIC 0x52504641U /* "AFPR" */
#define PROV_VERSION 1U
#define PROV_SIZE 168U
#define PROV_OFFSET_HW_ID 8U
#define PROV_OFFSET_SERIAL 16U
#define PROV_OFFSET_VIN 32U
#define PROV_OFFSET_PUBLIC_KEY 56U
#define PROV_OFFSET_SA_KEY 128U
#define PROV_OFFSET_CRC 164U

aegis_status_t provisioning_write(const flash_dev_t *flash, const provisioning_t *data)
{
    uint8_t raw[PROV_SIZE];

    const aegis_status_t status = flash->read(flash->ctx, AEGIS_PROVISIONING_ADDR, raw, PROV_SIZE);
    if (status != AEGIS_OK) {
        return status;
    }
    for (size_t i = 0U; i < PROV_SIZE; i++) {
        if (raw[i] != 0xFFU) {
            return AEGIS_ERR_STATE; /* write-once region */
        }
    }

    (void)memset(raw, 0, sizeof(raw));
    aegis_put_le32(&raw[0], PROV_MAGIC);
    aegis_put_le32(&raw[4], PROV_VERSION);
    aegis_put_le32(&raw[PROV_OFFSET_HW_ID], data->hw_id);
    (void)memcpy(&raw[PROV_OFFSET_SERIAL], data->serial, AEGIS_SERIAL_LENGTH);
    (void)memcpy(&raw[PROV_OFFSET_VIN], data->vin, AEGIS_VIN_LENGTH);
    (void)memcpy(&raw[PROV_OFFSET_PUBLIC_KEY], data->public_key, CRYPTO_P256_PUBKEY_SIZE);
    (void)memcpy(&raw[PROV_OFFSET_SA_KEY], data->sa_key, AEGIS_SA_KEY_SIZE);
    aegis_put_le32(&raw[PROV_OFFSET_CRC], aegis_crc32(raw, PROV_OFFSET_CRC));

    return flash->program(flash->ctx, AEGIS_PROVISIONING_ADDR, raw, PROV_SIZE);
}

aegis_status_t provisioning_read(const flash_dev_t *flash, provisioning_t *data)
{
    uint8_t raw[PROV_SIZE];

    const aegis_status_t status = flash->read(flash->ctx, AEGIS_PROVISIONING_ADDR, raw, PROV_SIZE);
    if (status != AEGIS_OK) {
        return status;
    }
    if ((aegis_get_le32(&raw[0]) != PROV_MAGIC) || (aegis_get_le32(&raw[4]) != PROV_VERSION) ||
        (aegis_get_le32(&raw[PROV_OFFSET_CRC]) != aegis_crc32(raw, PROV_OFFSET_CRC))) {
        return AEGIS_ERR_CORRUPT;
    }
    data->hw_id = aegis_get_le32(&raw[PROV_OFFSET_HW_ID]);
    (void)memcpy(data->serial, &raw[PROV_OFFSET_SERIAL], AEGIS_SERIAL_LENGTH);
    (void)memcpy(data->vin, &raw[PROV_OFFSET_VIN], AEGIS_VIN_LENGTH);
    (void)memcpy(data->public_key, &raw[PROV_OFFSET_PUBLIC_KEY], CRYPTO_P256_PUBKEY_SIZE);
    (void)memcpy(data->sa_key, &raw[PROV_OFFSET_SA_KEY], AEGIS_SA_KEY_SIZE);
    return AEGIS_OK;
}

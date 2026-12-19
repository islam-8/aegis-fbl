/**
 * @file diag.c
 * @brief ECU diagnostic services bound to boot, update and security modules.
 */
#include "ecu_internal.h"

#include <string.h>

#include "aegis/byteorder.h"

#define DID_BOOT_SOFTWARE_ID 0xF180U
#define DID_APPLICATION_SOFTWARE_ID 0xF181U
#define DID_APPLICATION_FINGERPRINT 0xF184U
#define DID_ACTIVE_SESSION 0xF186U
#define DID_ECU_SERIAL 0xF18CU
#define DID_VIN 0xF190U
#define DID_BOOT_STATUS 0xFD00U
#define DID_MAX_LENGTH 32U
#define BOOT_STATUS_LENGTH 16U

#define ROUTINE_ERASE_MEMORY 0xFF00U
#define ROUTINE_CHECK_PROGRAMMING_DEPENDENCIES 0xFF01U
#define ROUTINE_CHECK_MEMORY 0x0202U

#define RESET_HARD 0x01U
#define RESET_SOFT 0x03U
#define SECURITY_REQUEST_SEED 0x11U
#define SECURITY_SEND_KEY 0x12U

#define COMMUNICATION_ENABLE_RX_TX 0x00U
#define COMMUNICATION_ENABLE_RX_DISABLE_TX 0x01U
#define COMMUNICATION_DISABLE_RX_TX 0x03U
#define COMMUNICATION_TYPE_NORMAL 0x01U
#define COMMUNICATION_TYPE_NORMAL_AND_NM 0x03U

#define DTC_SETTING_ON 0x01U
#define DTC_SETTING_OFF 0x02U
#define DTC_FORMAT_ISO14229_1 0x01U
#define REPORT_NUMBER_OF_DTC 0x01U
#define REPORT_DTC_BY_STATUS_MASK 0x02U
#define DTC_GROUP_ALL 0xFFFFFFU

/** RequestDownload maxNumberOfBlockLength: SID + counter + 1024 data bytes. */
#define TRANSFER_MAX_BLOCK_LENGTH 1026U

void diag_session_response(uint8_t response[DIAG_SESSION_RESPONSE_LENGTH], uint8_t session)
{
    response[0] = 0x50U;
    response[1] = session;
    aegis_put_be16(&response[2], UDS_P2_MS);
    aegis_put_be16(&response[4], (uint16_t)(UDS_P2_STAR_MS / 10U));
}

/* The ECU resets before this job could ever complete. */
static uint8_t wait_for_reset(void *ctx, uds_msg_t *msg)
{
    (void)ctx;
    (void)msg;
    return UDS_NRC_RESPONSE_PENDING;
}

static uint8_t session_control(void *ctx, uds_msg_t *msg)
{
    ecu_t *ecu = ctx;
    const uint8_t session = msg->subfunction;

    if (msg->request_length != 2U) {
        return UDS_NRC_INCORRECT_LENGTH;
    }
    if ((session != UDS_SESSION_DEFAULT) && (session != UDS_SESSION_PROGRAMMING) &&
        (session != UDS_SESSION_EXTENDED)) {
        return UDS_NRC_SUBFUNCTION_NOT_SUPPORTED;
    }
    if ((ecu->mode == ECU_MODE_APPLICATION) && (session == UDS_SESSION_PROGRAMMING)) {
        if (ecu->uds.session != UDS_SESSION_EXTENDED) {
            return UDS_NRC_SUBFUNCTION_NOT_IN_SESSION;
        }
        /* The application hands over to the bootloader through a journaled flag. */
        boot_record_t record = ecu->nvm.current;
        record.flags = (uint8_t)(record.flags | NVM_FLAG_PROGRAMMING_REQUEST);
        if (nvm_commit(&ecu->nvm, &record) != AEGIS_OK) {
            return UDS_NRC_PROGRAMMING_FAILURE;
        }
        ecu->reset_requested = true;
        msg->job = wait_for_reset;
        return UDS_NRC_RESPONSE_PENDING;
    }
    if ((ecu->mode == ECU_MODE_BOOTLOADER) && (session == UDS_SESSION_DEFAULT) &&
        (ecu->uds.session != UDS_SESSION_DEFAULT)) {
        ecu->reset_requested = true; /* leaving the bootloader restarts the application */
    }
    uds_server_enter_session(&ecu->uds, session, msg->now_us);
    diag_session_response(msg->response, session);
    msg->response_length = DIAG_SESSION_RESPONSE_LENGTH;
    return UDS_NRC_POSITIVE;
}

static uint8_t ecu_reset(void *ctx, uds_msg_t *msg)
{
    ecu_t *ecu = ctx;

    if (msg->request_length != 2U) {
        return UDS_NRC_INCORRECT_LENGTH;
    }
    if ((msg->subfunction != RESET_HARD) && (msg->subfunction != RESET_SOFT)) {
        return UDS_NRC_SUBFUNCTION_NOT_SUPPORTED;
    }
    ecu->reset_requested = true; /* executed once the response has left */
    msg->response[1] = msg->subfunction;
    msg->response_length = 2U;
    return UDS_NRC_POSITIVE;
}

static void build_boot_status(const ecu_t *ecu, uint8_t status[BOOT_STATUS_LENGTH])
{
    const boot_record_t *record = &ecu->nvm.current;

    status[0] = (uint8_t)ecu->mode;
    status[1] = ecu->running_slot;
    status[2] = record->confirmed_slot;
    status[3] = record->trial_slot;
    status[4] = record->trial_attempts_left;
    status[5] = record->slot_state[AEGIS_SLOT_A];
    status[6] = record->slot_state[AEGIS_SLOT_B];
    status[7] = record->security_failed_attempts;
    aegis_put_be32(&status[8], record->min_security_version);
    aegis_put_be32(&status[12], ecu->running_version);
}

static bool read_did(const ecu_t *ecu, uint16_t did, uint8_t value[DID_MAX_LENGTH], size_t *length)
{
    static const char boot_id[] = ECU_BOOT_SOFTWARE_ID;
    bool supported = true;

    switch (did) {
    case DID_BOOT_SOFTWARE_ID:
        *length = sizeof(boot_id) - 1U;
        (void)memcpy(value, boot_id, *length);
        break;
    case DID_APPLICATION_SOFTWARE_ID:
        aegis_put_be32(value, ecu->running_version);
        *length = 4U;
        break;
    case DID_APPLICATION_FINGERPRINT:
        *length = NVM_FINGERPRINT_SIZE;
        (void)memcpy(value, ecu->nvm.current.fingerprint, *length);
        break;
    case DID_ACTIVE_SESSION:
        value[0] = ecu->uds.session;
        *length = 1U;
        break;
    case DID_ECU_SERIAL:
        *length = AEGIS_SERIAL_LENGTH;
        (void)memcpy(value, ecu->provisioning.serial, *length);
        break;
    case DID_VIN:
        *length = AEGIS_VIN_LENGTH;
        (void)memcpy(value, ecu->provisioning.vin, *length);
        break;
    case DID_BOOT_STATUS:
        build_boot_status(ecu, value);
        *length = BOOT_STATUS_LENGTH;
        break;
    default:
        supported = false;
        break;
    }
    return supported;
}

static uint8_t read_data_by_identifier(void *ctx, uds_msg_t *msg)
{
    const ecu_t *ecu = ctx;
    size_t out = 1U;
    uint32_t found = 0U;

    if (((msg->request_length - 1U) % 2U) != 0U) {
        return UDS_NRC_INCORRECT_LENGTH;
    }
    for (size_t i = 1U; (i + 1U) < msg->request_length; i += 2U) {
        const uint16_t did = aegis_get_be16(&msg->request[i]);
        uint8_t value[DID_MAX_LENGTH];
        size_t length = 0U;

        if (read_did(ecu, did, value, &length)) {
            if ((out + 2U + length) > msg->response_size) {
                return UDS_NRC_RESPONSE_TOO_LONG;
            }
            aegis_put_be16(&msg->response[out], did);
            (void)memcpy(&msg->response[out + 2U], value, length);
            out += 2U + length;
            found++;
        }
    }
    if (found == 0U) {
        return UDS_NRC_REQUEST_OUT_OF_RANGE;
    }
    msg->response_length = out;
    return UDS_NRC_POSITIVE;
}

static uint8_t write_data_by_identifier(void *ctx, uds_msg_t *msg)
{
    ecu_t *ecu = ctx;
    const uint16_t did = aegis_get_be16(&msg->request[1]);

    if (did != DID_APPLICATION_FINGERPRINT) {
        return UDS_NRC_REQUEST_OUT_OF_RANGE;
    }
    if (msg->request_length != (3U + NVM_FINGERPRINT_SIZE)) {
        return UDS_NRC_INCORRECT_LENGTH;
    }
    boot_record_t record = ecu->nvm.current;
    (void)memcpy(record.fingerprint, &msg->request[3], NVM_FINGERPRINT_SIZE);
    if (nvm_commit(&ecu->nvm, &record) != AEGIS_OK) {
        return UDS_NRC_PROGRAMMING_FAILURE;
    }
    ecu->fingerprint_written = true;
    aegis_put_be16(&msg->response[1], did);
    msg->response_length = 3U;
    return UDS_NRC_POSITIVE;
}

static uint8_t security_access(void *ctx, uds_msg_t *msg)
{
    ecu_t *ecu = ctx;
    uint8_t nrc = UDS_NRC_SUBFUNCTION_NOT_SUPPORTED;

    if (msg->subfunction == SECURITY_REQUEST_SEED) {
        if (msg->request_length != 2U) {
            return UDS_NRC_INCORRECT_LENGTH;
        }
        nrc = secacc_request_seed(&ecu->secacc, &msg->response[2], msg->now_us);
        msg->response_length = 2U + SECACC_SEED_SIZE;
    } else if (msg->subfunction == SECURITY_SEND_KEY) {
        if (msg->request_length != (2U + SECACC_KEY_SIZE)) {
            return UDS_NRC_INCORRECT_LENGTH;
        }
        nrc = secacc_send_key(&ecu->secacc, SECURITY_REQUEST_SEED, &msg->request[2], msg->now_us);
        msg->response_length = 2U;
        if (nrc == UDS_NRC_EXCEEDED_ATTEMPTS) {
            ecu_record_dtc(ecu, DTC_SECURITY_LOCKOUT);
            ecu_emit(ecu, ECU_EVENT_SECURITY_LOCKOUT, AEGIS_SLOT_NONE, 0U, 0U);
        }
    } else {
        /* unsupported access level */
    }
    msg->response[1] = msg->subfunction;
    return nrc;
}

static uint8_t communication_control(void *ctx, uds_msg_t *msg)
{
    ecu_t *ecu = ctx;
    const uint8_t control = msg->subfunction;

    if (msg->request_length != 3U) {
        return UDS_NRC_INCORRECT_LENGTH;
    }
    if ((control != COMMUNICATION_ENABLE_RX_TX) &&
        (control != COMMUNICATION_ENABLE_RX_DISABLE_TX) &&
        (control != COMMUNICATION_DISABLE_RX_TX)) {
        return UDS_NRC_SUBFUNCTION_NOT_SUPPORTED;
    }
    const uint8_t type = msg->request[2];
    if ((type != COMMUNICATION_TYPE_NORMAL) && (type != COMMUNICATION_TYPE_NORMAL_AND_NM)) {
        return UDS_NRC_REQUEST_OUT_OF_RANGE;
    }
    ecu->tx_enabled = control == COMMUNICATION_ENABLE_RX_TX;
    msg->response[1] = control;
    msg->response_length = 2U;
    return UDS_NRC_POSITIVE;
}

static uint8_t control_dtc_setting(void *ctx, uds_msg_t *msg)
{
    ecu_t *ecu = ctx;

    if (msg->request_length != 2U) {
        return UDS_NRC_INCORRECT_LENGTH;
    }
    if ((msg->subfunction != DTC_SETTING_ON) && (msg->subfunction != DTC_SETTING_OFF)) {
        return UDS_NRC_SUBFUNCTION_NOT_SUPPORTED;
    }
    ecu->dtc_setting_on = msg->subfunction == DTC_SETTING_ON;
    msg->response[1] = msg->subfunction;
    msg->response_length = 2U;
    return UDS_NRC_POSITIVE;
}

static void routine_response(uds_msg_t *msg, uint16_t routine, uint8_t status)
{
    msg->response[1] = 0x01U; /* startRoutine */
    aegis_put_be16(&msg->response[2], routine);
    msg->response[4] = status;
    msg->response_length = 5U;
}

static uint8_t job_erase(void *ctx, uds_msg_t *msg)
{
    ecu_t *ecu = ctx;
    const aegis_status_t status = update_erase_step(&ecu->update);

    if (status == AEGIS_PENDING) {
        return UDS_NRC_RESPONSE_PENDING;
    }
    if (status != AEGIS_OK) {
        return UDS_NRC_PROGRAMMING_FAILURE;
    }
    routine_response(msg, ROUTINE_ERASE_MEMORY, 0U);
    return UDS_NRC_POSITIVE;
}

static uint8_t start_erase(ecu_t *ecu, uds_msg_t *msg)
{
    if (msg->request_length != 12U) {
        return UDS_NRC_INCORRECT_LENGTH;
    }
    const uint32_t address = aegis_get_be32(&msg->request[4]);
    const uint32_t size = aegis_get_be32(&msg->request[8]);
    if ((address != UPDATE_DOWNLOAD_ADDRESS) || (size == 0U) ||
        (size > ecu->cfg.layout.slot_size)) {
        return UDS_NRC_REQUEST_OUT_OF_RANGE;
    }
    if (!ecu->fingerprint_written) {
        return UDS_NRC_CONDITIONS_NOT_CORRECT;
    }
    if (update_erase_start(&ecu->update) != AEGIS_OK) {
        return UDS_NRC_PROGRAMMING_FAILURE;
    }
    msg->job = job_erase;
    return UDS_NRC_RESPONSE_PENDING;
}

static uint8_t finish_check(ecu_t *ecu, uds_msg_t *msg, image_result_t result)
{
    ecu_emit(ecu, ECU_EVENT_VERIFY_RESULT, ecu->update.target, (uint8_t)result, 0U);
    if (result != IMAGE_OK) {
        ecu_record_dtc(ecu, DTC_PROGRAMMING_FAILURE);
    }
    routine_response(msg, ROUTINE_CHECK_MEMORY, (uint8_t)result);
    return UDS_NRC_POSITIVE;
}

static uint8_t job_check_memory(void *ctx, uds_msg_t *msg)
{
    ecu_t *ecu = ctx;
    const image_result_t result = update_verify_step(&ecu->update);

    if (result == IMAGE_PENDING) {
        return UDS_NRC_RESPONSE_PENDING;
    }
    return finish_check(ecu, msg, result);
}

static uint8_t start_check_memory(ecu_t *ecu, uds_msg_t *msg)
{
    if (msg->request_length != 4U) {
        return UDS_NRC_INCORRECT_LENGTH;
    }
    if (ecu->update.state != UPDATE_TRANSFERRED) {
        return UDS_NRC_REQUEST_SEQUENCE_ERROR;
    }
    const image_result_t result = update_verify_start(&ecu->update);
    if (result != IMAGE_PENDING) {
        return finish_check(ecu, msg, result);
    }
    msg->job = job_check_memory;
    return UDS_NRC_RESPONSE_PENDING;
}

static uint8_t check_dependencies(ecu_t *ecu, uds_msg_t *msg)
{
    if (msg->request_length != 4U) {
        return UDS_NRC_INCORRECT_LENGTH;
    }
    if (ecu->update.state != UPDATE_VERIFIED) {
        return UDS_NRC_CONDITIONS_NOT_CORRECT;
    }
    const uint8_t target = ecu->update.target;
    const image_result_t result = update_activate(&ecu->update);
    if (result == IMAGE_OK) {
        ecu_emit(ecu, ECU_EVENT_ACTIVATED, target, 0U, 0U);
    }
    routine_response(msg, ROUTINE_CHECK_PROGRAMMING_DEPENDENCIES, (uint8_t)result);
    return UDS_NRC_POSITIVE;
}

static uint8_t routine_control(void *ctx, uds_msg_t *msg)
{
    ecu_t *ecu = ctx;
    uint8_t nrc;

    if (msg->subfunction != 0x01U) {
        return UDS_NRC_SUBFUNCTION_NOT_SUPPORTED;
    }
    switch (aegis_get_be16(&msg->request[2])) {
    case ROUTINE_ERASE_MEMORY:
        nrc = start_erase(ecu, msg);
        break;
    case ROUTINE_CHECK_MEMORY:
        nrc = start_check_memory(ecu, msg);
        break;
    case ROUTINE_CHECK_PROGRAMMING_DEPENDENCIES:
        nrc = check_dependencies(ecu, msg);
        break;
    default:
        nrc = UDS_NRC_REQUEST_OUT_OF_RANGE;
        break;
    }
    return nrc;
}

static uint8_t request_download(void *ctx, uds_msg_t *msg)
{
    ecu_t *ecu = ctx;

    /* dataFormatIdentifier 0x00 (plain), addressAndLengthFormatIdentifier 0x44 */
    if ((msg->request[1] != 0x00U) || (msg->request[2] != 0x44U)) {
        return UDS_NRC_REQUEST_OUT_OF_RANGE;
    }
    if (msg->request_length != 11U) {
        return UDS_NRC_INCORRECT_LENGTH;
    }
    const aegis_status_t status = update_download_begin(
        &ecu->update, aegis_get_be32(&msg->request[3]), aegis_get_be32(&msg->request[7]));
    if (status == AEGIS_ERR_PARAM) {
        return UDS_NRC_REQUEST_OUT_OF_RANGE;
    }
    if (status != AEGIS_OK) {
        return UDS_NRC_DOWNLOAD_NOT_ACCEPTED;
    }
    ecu->next_block = 1U;
    ecu->block_accepted = false;
    msg->response[1] = 0x20U; /* two byte maxNumberOfBlockLength */
    aegis_put_be16(&msg->response[2], TRANSFER_MAX_BLOCK_LENGTH);
    msg->response_length = 4U;
    return UDS_NRC_POSITIVE;
}

static uint8_t transfer_data(void *ctx, uds_msg_t *msg)
{
    ecu_t *ecu = ctx;

    if (ecu->update.state != UPDATE_DOWNLOADING) {
        return UDS_NRC_REQUEST_SEQUENCE_ERROR;
    }
    if ((msg->request_length < 3U) || (msg->request_length > TRANSFER_MAX_BLOCK_LENGTH)) {
        return UDS_NRC_INCORRECT_LENGTH;
    }
    const uint8_t counter = msg->request[1];
    const bool retransmission = ecu->block_accepted && (counter == (uint8_t)(ecu->next_block - 1U));
    if (!retransmission) {
        if (counter != ecu->next_block) {
            return UDS_NRC_WRONG_BLOCK_COUNTER;
        }
        const aegis_status_t status = update_download_write(&ecu->update, &msg->request[2],
                                                            (uint32_t)(msg->request_length - 2U));
        if (status == AEGIS_ERR_PARAM) {
            return UDS_NRC_TRANSFER_SUSPENDED;
        }
        if (status != AEGIS_OK) {
            return UDS_NRC_PROGRAMMING_FAILURE;
        }
        ecu->next_block = (uint8_t)(ecu->next_block + 1U); /* wraps 0xFF -> 0x00 */
        ecu->block_accepted = true;
    }
    /* A repeated block (lost response) is acknowledged without writing twice. */
    msg->response[1] = counter;
    msg->response_length = 2U;
    return UDS_NRC_POSITIVE;
}

static uint8_t request_transfer_exit(void *ctx, uds_msg_t *msg)
{
    ecu_t *ecu = ctx;

    if (msg->request_length != 1U) {
        return UDS_NRC_INCORRECT_LENGTH;
    }
    const aegis_status_t status = update_download_finish(&ecu->update);
    if (status == AEGIS_ERR_STATE) {
        return UDS_NRC_REQUEST_SEQUENCE_ERROR;
    }
    if (status != AEGIS_OK) {
        return UDS_NRC_PROGRAMMING_FAILURE;
    }
    msg->response_length = 1U;
    return UDS_NRC_POSITIVE;
}

static uint8_t tester_present(void *ctx, uds_msg_t *msg)
{
    (void)ctx;
    if (msg->request_length != 2U) {
        return UDS_NRC_INCORRECT_LENGTH;
    }
    if (msg->subfunction != 0x00U) {
        return UDS_NRC_SUBFUNCTION_NOT_SUPPORTED;
    }
    msg->response[1] = 0x00U;
    msg->response_length = 2U;
    return UDS_NRC_POSITIVE;
}

static uint8_t clear_diagnostic_information(void *ctx, uds_msg_t *msg)
{
    ecu_t *ecu = ctx;

    if (msg->request_length != 4U) {
        return UDS_NRC_INCORRECT_LENGTH;
    }
    const uint32_t group = ((uint32_t)msg->request[1] << 16U) | ((uint32_t)msg->request[2] << 8U) |
                           (uint32_t)msg->request[3];
    if (group != DTC_GROUP_ALL) {
        return UDS_NRC_REQUEST_OUT_OF_RANGE;
    }
    boot_record_t record = ecu->nvm.current;
    (void)memset(record.dtc_status, 0, sizeof(record.dtc_status));
    if (nvm_commit(&ecu->nvm, &record) != AEGIS_OK) {
        return UDS_NRC_PROGRAMMING_FAILURE;
    }
    msg->response_length = 1U;
    return UDS_NRC_POSITIVE;
}

static uint8_t read_dtc_information(void *ctx, uds_msg_t *msg)
{
    static const uint32_t dtc_codes[DTC_COUNT] = {
        0x060200U, /* P0602 control module programming error */
        0x060100U, /* P0601 internal control module memory checksum error */
        0x1F0100U, /* manufacturer specific: software rollback performed */
        0x1F0200U  /* manufacturer specific: security access lockout */
    };
    const ecu_t *ecu = ctx;

    if ((msg->subfunction != REPORT_NUMBER_OF_DTC) &&
        (msg->subfunction != REPORT_DTC_BY_STATUS_MASK)) {
        return UDS_NRC_SUBFUNCTION_NOT_SUPPORTED;
    }
    if (msg->request_length != 3U) {
        return UDS_NRC_INCORRECT_LENGTH;
    }
    const uint8_t mask = msg->request[2];
    size_t out = 3U;
    uint16_t count = 0U;

    msg->response[1] = msg->subfunction;
    msg->response[2] = DTC_STATUS_FAILED_CONFIRMED; /* statusAvailabilityMask */
    for (uint32_t i = 0U; i < DTC_COUNT; i++) {
        const uint8_t status = ecu->nvm.current.dtc_status[i];
        if ((status & mask) != 0U) {
            count++;
            if (msg->subfunction == REPORT_DTC_BY_STATUS_MASK) {
                msg->response[out] = (uint8_t)(dtc_codes[i] >> 16U);
                msg->response[out + 1U] = (uint8_t)((dtc_codes[i] >> 8U) & 0xFFU);
                msg->response[out + 2U] = (uint8_t)(dtc_codes[i] & 0xFFU);
                msg->response[out + 3U] = status;
                out += 4U;
            }
        }
    }
    if (msg->subfunction == REPORT_NUMBER_OF_DTC) {
        msg->response[3] = DTC_FORMAT_ISO14229_1;
        aegis_put_be16(&msg->response[4], count);
        out = 6U;
    }
    msg->response_length = out;
    return UDS_NRC_POSITIVE;
}

const uds_service_t *diag_service_table(size_t *count)
{
    static const uds_service_t services[] = {
        /* sid, sessions, security, sub-function, min length, handler */
        {0x10U, UDS_IN_ALL, false, true, 2U, session_control},
        {0x11U, UDS_IN_ALL, false, true, 2U, ecu_reset},
        {0x14U, UDS_IN_DEFAULT | UDS_IN_EXTENDED, false, false, 4U, clear_diagnostic_information},
        {0x19U, UDS_IN_ALL, false, true, 2U, read_dtc_information},
        {0x22U, UDS_IN_ALL, false, false, 3U, read_data_by_identifier},
        {0x27U, UDS_IN_PROGRAMMING, false, true, 2U, security_access},
        {0x28U, UDS_IN_EXTENDED | UDS_IN_PROGRAMMING, false, true, 3U, communication_control},
        {0x2EU, UDS_IN_PROGRAMMING, true, false, 4U, write_data_by_identifier},
        {0x31U, UDS_IN_PROGRAMMING, true, true, 4U, routine_control},
        {0x34U, UDS_IN_PROGRAMMING, true, false, 3U, request_download},
        {0x36U, UDS_IN_PROGRAMMING, true, false, 2U, transfer_data},
        {0x37U, UDS_IN_PROGRAMMING, true, false, 1U, request_transfer_exit},
        {0x3EU, UDS_IN_ALL, false, true, 2U, tester_present},
        {0x85U, UDS_IN_EXTENDED | UDS_IN_PROGRAMMING, false, true, 2U, control_dtc_setting},
    };

    *count = sizeof(services) / sizeof(services[0]);
    return services;
}

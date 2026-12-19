/**
 * @file uds.h
 * @brief Transport-independent ISO 14229-1 server: dispatch, negative response
 *        precedence, sessions, S3 supervision and response-pending jobs.
 *
 * The server knows nothing about flashing; services are supplied as a table.
 */
#ifndef AEGIS_UDS_H
#define AEGIS_UDS_H

#include "aegis/types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define UDS_NRC_POSITIVE 0x00U
#define UDS_NRC_SERVICE_NOT_SUPPORTED 0x11U
#define UDS_NRC_SUBFUNCTION_NOT_SUPPORTED 0x12U
#define UDS_NRC_INCORRECT_LENGTH 0x13U
#define UDS_NRC_RESPONSE_TOO_LONG 0x14U
#define UDS_NRC_BUSY_REPEAT_REQUEST 0x21U
#define UDS_NRC_CONDITIONS_NOT_CORRECT 0x22U
#define UDS_NRC_REQUEST_SEQUENCE_ERROR 0x24U
#define UDS_NRC_REQUEST_OUT_OF_RANGE 0x31U
#define UDS_NRC_SECURITY_ACCESS_DENIED 0x33U
#define UDS_NRC_INVALID_KEY 0x35U
#define UDS_NRC_EXCEEDED_ATTEMPTS 0x36U
#define UDS_NRC_TIME_DELAY_NOT_EXPIRED 0x37U
#define UDS_NRC_DOWNLOAD_NOT_ACCEPTED 0x70U
#define UDS_NRC_TRANSFER_SUSPENDED 0x71U
#define UDS_NRC_PROGRAMMING_FAILURE 0x72U
#define UDS_NRC_WRONG_BLOCK_COUNTER 0x73U
#define UDS_NRC_RESPONSE_PENDING 0x78U
#define UDS_NRC_SUBFUNCTION_NOT_IN_SESSION 0x7EU
#define UDS_NRC_SERVICE_NOT_IN_SESSION 0x7FU

#define UDS_SESSION_DEFAULT 0x01U
#define UDS_SESSION_PROGRAMMING 0x02U
#define UDS_SESSION_EXTENDED 0x03U

#define UDS_IN_DEFAULT 0x01U
#define UDS_IN_PROGRAMMING 0x02U
#define UDS_IN_EXTENDED 0x04U
#define UDS_IN_ALL (UDS_IN_DEFAULT | UDS_IN_PROGRAMMING | UDS_IN_EXTENDED)

#define UDS_P2_MS 50U
#define UDS_P2_STAR_MS 5000U
#define UDS_S3_US 5000000ULL
#define UDS_PENDING_REPEAT_US 2000000ULL /**< Must stay well below P2*. */
#define UDS_RESPONSE_SIZE 256U

typedef enum { UDS_PHYSICAL = 0, UDS_FUNCTIONAL } uds_addressing_t;

typedef struct uds_msg uds_msg_t;
/** Returns 0 for a positive response, otherwise a negative response code. */
typedef uint8_t (*uds_handler_t)(void *ctx, uds_msg_t *msg);

struct uds_msg {
    const uint8_t *request; /**< NULL while running a pending job. */
    size_t request_length;
    uint8_t *response; /**< response[0] is pre-set to SID + 0x40. */
    size_t response_size;
    size_t response_length;
    uint8_t subfunction; /**< Without the suppressPosRspMsgIndicationBit. */
    uds_addressing_t addressing;
    uint64_t now_us;
    uds_handler_t job; /**< Set when returning UDS_NRC_RESPONSE_PENDING. */
};

typedef struct {
    uint8_t sid;
    uint8_t sessions; /**< UDS_IN_* mask. */
    bool needs_security;
    bool has_subfunction;
    uint8_t min_length;
    uds_handler_t handler;
} uds_service_t;

typedef struct {
    const uds_service_t *services;
    size_t service_count;
    void *ctx;
    bool (*send)(void *ctx, const uint8_t *data, size_t length, uint64_t now_us);
    bool (*is_unlocked)(void *ctx);
    void (*on_session_change)(void *ctx, uint8_t session, bool timed_out);
} uds_config_t;

typedef struct {
    uds_config_t cfg;
    uint8_t session;
    uint64_t s3_deadline_us;
    uds_handler_t job;
    uint8_t job_sid;
    uint8_t job_subfunction;
    uint64_t next_pending_us;
    uint8_t response[UDS_RESPONSE_SIZE];
} uds_server_t;

void uds_server_init(uds_server_t *server, const uds_config_t *cfg);
void uds_server_on_request(uds_server_t *server, const uint8_t *request, size_t length,
                           uds_addressing_t addressing, uint64_t now_us);
void uds_server_poll(uds_server_t *server, uint64_t now_us);
void uds_server_enter_session(uds_server_t *server, uint8_t session, uint64_t now_us);
bool uds_server_busy(const uds_server_t *server);

#ifdef __cplusplus
}
#endif

#endif /* AEGIS_UDS_H */

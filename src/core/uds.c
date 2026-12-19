/**
 * @file uds.c
 * @brief ISO 14229-1 server core.
 */
#include "aegis/uds.h"

#include <string.h>

#define SID_NEGATIVE_RESPONSE 0x7FU
#define SID_TESTER_PRESENT 0x3EU
#define POSITIVE_RESPONSE_OFFSET 0x40U
#define SUPPRESS_POSITIVE_RESPONSE 0x80U

static uint8_t session_bit(uint8_t session)
{
    uint8_t bit;

    switch (session) {
    case UDS_SESSION_DEFAULT:
        bit = UDS_IN_DEFAULT;
        break;
    case UDS_SESSION_PROGRAMMING:
        bit = UDS_IN_PROGRAMMING;
        break;
    case UDS_SESSION_EXTENDED:
        bit = UDS_IN_EXTENDED;
        break;
    default:
        bit = 0U;
        break;
    }
    return bit;
}

static void send_negative(uds_server_t *server, uint8_t sid, uint8_t nrc, uint64_t now_us)
{
    const uint8_t pdu[3] = {SID_NEGATIVE_RESPONSE, sid, nrc};

    (void)server->cfg.send(server->cfg.ctx, pdu, sizeof(pdu), now_us);
}

/* ISO 14229-1: some NRCs are never sent for functionally addressed requests. */
static void reject(uds_server_t *server, uint8_t sid, uint8_t nrc, uds_addressing_t addressing,
                   uint64_t now_us)
{
    const bool silent =
        (addressing == UDS_FUNCTIONAL) &&
        ((nrc == UDS_NRC_SERVICE_NOT_SUPPORTED) || (nrc == UDS_NRC_SUBFUNCTION_NOT_SUPPORTED) ||
         (nrc == UDS_NRC_REQUEST_OUT_OF_RANGE) || (nrc == UDS_NRC_SUBFUNCTION_NOT_IN_SESSION) ||
         (nrc == UDS_NRC_SERVICE_NOT_IN_SESSION));
    if (!silent) {
        send_negative(server, sid, nrc, now_us);
    }
}

static void restart_s3(uds_server_t *server, uint64_t now_us)
{
    server->s3_deadline_us = now_us + UDS_S3_US;
}

void uds_server_init(uds_server_t *server, const uds_config_t *cfg)
{
    (void)memset(server, 0, sizeof(*server));
    server->cfg = *cfg;
    server->session = UDS_SESSION_DEFAULT;
}

void uds_server_enter_session(uds_server_t *server, uint8_t session, uint64_t now_us)
{
    server->session = session;
    restart_s3(server, now_us);
    server->cfg.on_session_change(server->cfg.ctx, session, false);
}

static const uds_service_t *find_service(const uds_server_t *server, uint8_t sid)
{
    const uds_service_t *found = NULL;

    for (size_t i = 0U; (i < server->cfg.service_count) && (found == NULL); i++) {
        if (server->cfg.services[i].sid == sid) {
            found = &server->cfg.services[i];
        }
    }
    return found;
}

/* Negative response precedence of ISO 14229-1 (general server behaviour). */
static uint8_t precheck(const uds_server_t *server, const uds_service_t *service, size_t length)
{
    if (service == NULL) {
        return UDS_NRC_SERVICE_NOT_SUPPORTED;
    }
    if ((service->sessions & session_bit(server->session)) == 0U) {
        return UDS_NRC_SERVICE_NOT_IN_SESSION;
    }
    if (service->needs_security && !server->cfg.is_unlocked(server->cfg.ctx)) {
        return UDS_NRC_SECURITY_ACCESS_DENIED;
    }
    if (length < service->min_length) {
        return UDS_NRC_INCORRECT_LENGTH;
    }
    return UDS_NRC_POSITIVE;
}

static void prepare_message(uds_server_t *server, uds_msg_t *msg, uint8_t sid, uint64_t now_us)
{
    (void)memset(msg, 0, sizeof(*msg));
    msg->response = server->response;
    msg->response_size = sizeof(server->response);
    msg->response[0] = (uint8_t)(sid + POSITIVE_RESPONSE_OFFSET);
    msg->response_length = 1U;
    msg->now_us = now_us;
}

static void dispatch(uds_server_t *server, const uds_service_t *service, const uint8_t *request,
                     size_t length, uds_addressing_t addressing, uint64_t now_us)
{
    const uint8_t sid = request[0];
    bool suppress = false;
    uds_msg_t msg;

    prepare_message(server, &msg, sid, now_us);
    msg.request = request;
    msg.request_length = length;
    msg.addressing = addressing;
    if (service->has_subfunction) {
        suppress = (request[1] & SUPPRESS_POSITIVE_RESPONSE) != 0U;
        msg.subfunction = (uint8_t)(request[1] & (uint8_t)~SUPPRESS_POSITIVE_RESPONSE);
    }

    const uint8_t nrc = service->handler(server->cfg.ctx, &msg);
    if ((nrc == UDS_NRC_RESPONSE_PENDING) && (msg.job != NULL)) {
        server->job = msg.job;
        server->job_sid = sid;
        server->job_subfunction = msg.subfunction;
        server->next_pending_us = now_us + UDS_PENDING_REPEAT_US;
        send_negative(server, sid, UDS_NRC_RESPONSE_PENDING, now_us);
    } else if (nrc != UDS_NRC_POSITIVE) {
        reject(server, sid, nrc, addressing, now_us);
    } else if (!suppress) {
        (void)server->cfg.send(server->cfg.ctx, server->response, msg.response_length, now_us);
    } else {
        /* suppressPosRspMsgIndicationBit set: stay quiet */
    }
}

void uds_server_on_request(uds_server_t *server, const uint8_t *request, size_t length,
                           uds_addressing_t addressing, uint64_t now_us)
{
    if (length == 0U) {
        return;
    }
    const uint8_t sid = request[0];

    if (server->job != NULL) {
        /* While a response is pending only a suppressed TesterPresent is tolerated. */
        const bool keep_alive = (sid == SID_TESTER_PRESENT) && (length == 2U) &&
                                (request[1] == SUPPRESS_POSITIVE_RESPONSE);
        if (!keep_alive) {
            reject(server, sid, UDS_NRC_BUSY_REPEAT_REQUEST, addressing, now_us);
        }
        return;
    }
    const uds_service_t *service = find_service(server, sid);
    const uint8_t nrc = precheck(server, service, length);
    if (nrc != UDS_NRC_POSITIVE) {
        reject(server, sid, nrc, addressing, now_us);
    } else {
        dispatch(server, service, request, length, addressing, now_us);
    }
    restart_s3(server, now_us);
}

static void run_job(uds_server_t *server, uint64_t now_us)
{
    uds_msg_t msg;

    prepare_message(server, &msg, server->job_sid, now_us);
    msg.subfunction = server->job_subfunction;

    const uint8_t nrc = server->job(server->cfg.ctx, &msg);
    if (nrc == UDS_NRC_RESPONSE_PENDING) {
        if (now_us >= server->next_pending_us) {
            send_negative(server, server->job_sid, UDS_NRC_RESPONSE_PENDING, now_us);
            server->next_pending_us = now_us + UDS_PENDING_REPEAT_US;
        }
        return;
    }
    server->job = NULL;
    /* After a 0x78 the final response is sent even if it was to be suppressed. */
    if (nrc == UDS_NRC_POSITIVE) {
        (void)server->cfg.send(server->cfg.ctx, server->response, msg.response_length, now_us);
    } else {
        send_negative(server, server->job_sid, nrc, now_us);
    }
    restart_s3(server, now_us);
}

void uds_server_poll(uds_server_t *server, uint64_t now_us)
{
    if (server->job != NULL) {
        run_job(server, now_us); /* S3 does not run while we are busy */
        return;
    }
    if ((server->session != UDS_SESSION_DEFAULT) && (now_us >= server->s3_deadline_us)) {
        server->session = UDS_SESSION_DEFAULT;
        server->cfg.on_session_change(server->cfg.ctx, UDS_SESSION_DEFAULT, true);
    }
}

bool uds_server_busy(const uds_server_t *server)
{
    return server->job != NULL;
}

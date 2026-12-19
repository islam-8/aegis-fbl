/**
 * @file ecu_internal.h
 * @brief Hooks shared between the ECU runtime and its diagnostic services.
 */
#ifndef AEGIS_ECU_INTERNAL_H
#define AEGIS_ECU_INTERNAL_H

#include "aegis/ecu.h"

#define DIAG_SESSION_RESPONSE_LENGTH 6U

const uds_service_t *diag_service_table(size_t *count);
/** Builds the DiagnosticSessionControl positive response. */
void diag_session_response(uint8_t response[DIAG_SESSION_RESPONSE_LENGTH], uint8_t session);
void ecu_emit(ecu_t *ecu, ecu_event_type_t type, uint8_t slot, uint8_t detail, uint32_t version);
/** Stores a DTC unless ControlDTCSetting has switched recording off. */
void ecu_record_dtc(ecu_t *ecu, uint8_t dtc);

#endif /* AEGIS_ECU_INTERNAL_H */

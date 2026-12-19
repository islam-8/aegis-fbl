# ADR-0005: SecurityAccess design

Status: accepted (D-05)

## Context
Programming must require authentication. ISO 14229-1 offers 0x27 (seed/key) and 0x29 (authentication
with certificates). 0x27 is what most fielded ECUs implement today.

## Decision
UDS 0x27, levels 0x11/0x12. Seed: 16 random bytes, single use, never all zero (all zero means "already
unlocked"). Key: first 16 bytes of HMAC-SHA256(ECU key, level || seed), compared in constant time.
Each ECU has its own key, derived by the backend as HMAC(master, label || serial) and provisioned
at the factory, so one extracted key does not open the fleet.

Three wrong keys block further attempts for 10 s. The counter is stored in the journal *before* the key
is judged, and reloaded after a reset, so neither power removal nor a reboot yields a free guess. If the
counter cannot be written, the key is not evaluated at all (no "invalid key" oracle).

## Consequences
- Symmetric secrets exist in the backend. A production system should consider 0x29 with certificates and an HSM; the surrounding design does not change.
- The 10 s delay is a parameter of the ECU, shortened in tests.

Verified by: `Security.*`, `Validation.SeedGenerationFailureIsReportedNotIgnored`, `...AnAllZeroSeedIsNeverIssued`, `test_lockout_cannot_be_reset_by_removing_power`, `test_key_of_a_different_ecu_is_refused`.

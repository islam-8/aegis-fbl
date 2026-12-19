# Threat analysis (ISO/SAE 21434 style)

A compact threat analysis and risk assessment for the reprogramming path of one ECU. It
identifies assets, threats and the treatment chosen, and points at the test that demonstrates
each treatment. It is an engineering aid for this repository, not a compliance document: a real
TARA is scoped to a vehicle architecture and carries impact ratings agreed with the OEM.

**Assets:** (A1) integrity of the application software; (A2) availability of the ECU;
(A3) SecurityAccess keys; (A4) the update trust anchor (public key, security floor).
**Attacker model:** access to the diagnostic connector (OBD) or any node on the CAN bus; can send and
record frames, remove power from the ECU, and supply arbitrary images. No physical access to flash or debug ports (see "Out of scope").

| # | Threat | Asset | Treatment | Requirement | Demonstrated by |
|---|--------|-------|-----------|-------------|-----------------|
| T1 | Install attacker firmware through the diagnostic port | A1 | Signature over header and payload digest; SecurityAccess before any programming service | SWR-UPD-001, SWR-SEC-001 | `test_unauthentic_or_unsuitable_image_is_rejected`, `test_programming_is_impossible_without_security_access` |
| T2 | Downgrade to an old release with a known vulnerability | A1, A4 | Anti-rollback floor raised on confirmation; fallback never boots below it | SWR-UPD-003 | `test_downgrade_below_the_security_floor_is_refused`, `BootUpdate.FallbackNeverBreaksAntiRollback` |
| T3 | Modify an image in transit or in flash | A1 | Digest and signature at download and again at every boot | SWR-UPD-001 | `BootUpdate.VerificationRejectsInvalidImages`, `BootUpdate.CorruptedConfirmedImageFallsBackToTheOtherSlot` |
| T4 | Brute-force the SecurityAccess key | A3 | Three attempts, then a 10 s delay; 128 bit key | SWR-SEC-002 | `Security.LockoutSurvivesAPowerCycle` |
| T5 | Cut power right after a guess to avoid the counter | A3 | Counter stored before the key is judged; no judgement if it cannot be stored | SWR-SEC-002 | `Security.NoGuessIsEvaluatedUnlessTheAttemptIsFirstStored`, `test_lockout_cannot_be_reset_by_removing_power` |
| T6 | Replay a recorded key | A3 | Fresh random single-use seed, never all zero | SWR-SEC-001 | `Security.SeedsAreSingleUseAndFresh`, `Validation.AnAllZeroSeedIsNeverIssued` |
| T7 | Extract one ECU's key and use it fleet-wide | A3 | Per-ECU key derived from a backend master | SWR-SEC-001 | `test_key_of_a_different_ecu_is_refused` |
| T8 | Install software for another hardware variant | A2 | Hardware ID inside the signed header | SWR-UPD-002 | `test_unauthentic_or_unsuitable_image_is_rejected[other_hardware]` |
| T9 | Malformed ISO-TP or UDS frames (denial of service, memory corruption) | A2 | Length-checked parsers with a bounded buffer, no allocation, sanitizers, fuzzing | SWR-TP-002, SWR-DIA-001 | `IsoTp.MalformedFramesAreIgnored`, `fuzz_isotp`, `fuzz_uds`, `test_broken_transport_traffic_does_not_upset_the_ecu` |
| T10 | Brick the ECU with an interrupted or failing update | A2 | A/B slots, journaled commit point, trial boot with rollback | SWR-UPD-005, SWR-UPD-006 | `PowerFail.EveryCutPointLeavesABootableVerifiedImage`, `test_release_that_crashes_is_rolled_back_automatically` |
| T11 | Keep a privileged session open after the tester has gone | A3 | S3 timeout; every session change locks security | SWR-DIA-003 | `Sessions.S3TimeoutLeavesTheBootloader` |
| T12 | Hide a failed attack | A1 | DTCs for failed verification, rollback, integrity failure and lockout | SWR-DIA-007 | `Dtc.*`, `test_unauthentic_or_unsuitable_image_is_rejected` |

## Residual risk and out of scope

- **Physical attacks** (reading or glitching the flash, debug ports, probing the bus transceivers) need a hardware root of trust, debug lock and a secure boot ROM. Here the public key lives in a write-once flash sector; on silicon it belongs in OTP or an HSM.
- **Key storage.** The simulation keeps the ECU key and the backend keys in files; production uses an HSM on both sides.
- **SecurityAccess is symmetric.** UDS 0x29 with certificates removes the shared master secret from the backend.
- **No confidentiality** of firmware (no encryption), **no crypto agility** (ECDSA P-256 and SHA-256 are fixed), **no bus authentication** (SecOC is a different layer).
- **Denial of service by flooding** the bus is not addressed in software.

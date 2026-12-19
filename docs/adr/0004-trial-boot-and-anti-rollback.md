# ADR-0004: Trial boot, confirmation and the anti-rollback floor

Status: accepted (D-04)

## Context
A correctly signed image can still be broken. And refusing old software (anti-rollback) must not
make the ECU unable to fall back from a broken new release.

## Decision
- Activation arms a trial of three boots. Each boot consumes one attempt (journaled) before the image runs.
- The running application confirms itself after its self-test; only then are the slot state, the confirmed slot and the floor updated, in one record.
- If the attempts run out the slot is rejected, a rollback DTC is stored and the confirmed slot runs again.
- The floor rises at confirmation. A fallback to an older confirmed slot is allowed only if that image is still at or above the floor; otherwise the ECU stays in the bootloader.
- The bootloader gives up on a start-up that keeps failing after eight resets and waits for reprogramming.

## Consequences
- A broken release is undone by the ECU alone, without a workshop.
- Nothing can lower the floor, and a failed trial cannot raise it.
- After a security fix has been confirmed, an older image in the other slot is dead weight by design.

Verified by: `BootUpdate.ActivationArmsATrialAndConfirmationRaisesTheFloor`, `...UnconfirmedTrialRollsBackAfterThreeBoots`, `...FallbackNeverBreaksAntiRollback`, `Update.CrashingImageIsRolledBack`, `test_release_that_crashes_is_rolled_back_automatically`.

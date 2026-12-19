# ADR-0001: Injected hardware interfaces

Status: accepted (D-01)

## Context
The bootloader has to run on an MCU, but it has to be tested without one, including with
faults that are hard to cause on hardware (a power cut during the 143rd flash write).

## Decision
`src/core` and `src/crypto` contain no operating system calls and no allocation of their own.
Flash, CAN, entropy and time reach the core through small structures of function pointers
(`flash_dev_t`, `can_if_t`, `aegis_rng_t`, a monotonic microsecond argument). Cryptography is
one header (`crypto.h`) with a mbed TLS binding; an HSM driver would implement the same header.
The Linux adaptation (`src/host`) provides the NOR flash model, the CAN transports and `main`.

## Consequences
- The whole ECU runs inside a unit test with a fake clock and an in-memory bus: no sleeps, fully repeatable.
- The flash model can enforce ECC phrase rules and cut power at an exact operation.
- Porting means writing the adapters, not touching the logic.
- mbed TLS allocates big numbers internally; on a target this is configured with a static allocator or replaced by an HSM.

Verified by: the unit test bench (`tests/support/bench.cpp`), `FlashModel.*`, `PowerFail.*`.

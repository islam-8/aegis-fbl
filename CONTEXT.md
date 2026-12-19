# Domain context

Shared vocabulary, invariants and decision index for AegisFBL. If a word here and a word in
the code differ, the code is wrong.

## Glossary

| Term | Meaning |
|------|---------|
| ECU | Electronic control unit; here a Linux process (`vecu`) standing in for one. |
| FBL | Flash bootloader: the always-present software that decides what runs and accepts reprogramming. |
| Application | The software the FBL starts. In the simulation its behaviour is described by a small descriptor at the start of its payload (healthy or crashing). |
| Slot A / Slot B | The two application areas. Updates always go to the slot that is *not* confirmed. |
| Image | Signed container: 128 byte header (hardware ID, versions, payload digest, signature) plus payload. |
| Security version | Integer in the signed header, independent of the software version, compared with the anti-rollback floor. |
| Floor | `min_security_version` in the journal. Images below it are never booted or accepted. |
| Journal | Two flash sectors holding CRC-protected boot records; the newest valid record is the ECU's persistent state. |
| Commit point | The single journal record write that makes a state change visible. |
| Torn write | A flash program or erase interrupted by power loss, leaving part of the data written. |
| Phrase | The 8 byte flash programming unit; it may be programmed once between erases (ECC rule). |
| Verified | Slot state: signature and digest checked after download. Not yet proven to run. |
| Trial | State after activation: the new image is booted up to three times and must confirm itself. |
| Confirmed | Slot state: the image ran its self-test. Only now does the floor rise. |
| Rejected | Slot state: verification or trial failed; the slot is never booted again. |
| Rollback | Falling back from a failed trial to the confirmed slot (not to be confused with *anti*-rollback, which refuses old software). |
| Session | UDS diagnostic session: default (0x01), programming (0x02), extended (0x03). |
| S3 | Server timer: a non-default session ends after 5 s without a request. |
| P2 / P2* | Server response time limits: 50 ms, or 5 s after a response-pending (NRC 0x78). |
| NRC | Negative response code. |
| Physical / functional | Request addressing: to one ECU (0x7E0) or broadcast (0x7DF). |
| Fingerprint | 16 bytes written by the tester before programming, identifying who programmed the ECU. |
| DTC | Diagnostic trouble code, stored in the journal. |
| SecurityAccess | UDS service 0x27: seed/key authentication required before programming. |

## Invariants

1. The confirmed slot is never erased or programmed by an update.
2. All persistent state is the newest valid journal record; every change is exactly one record.
3. An image is executed only after its signature, digest, hardware ID and security version have been checked in this boot.
4. The floor rises only when an image is confirmed.
5. A failed SecurityAccess attempt is stored before the key is judged.
6. A trial image gets at most three boots.
7. A slot is marked empty in the journal before its first sector is erased.

## Decisions

| ID | Decision | Record |
|----|----------|--------|
| D-01 | Hardware (flash, CAN, crypto, clock, entropy) sits behind injected interfaces; the core has no OS calls and no allocation. | [ADR-0001](docs/adr/0001-injected-hardware-interfaces.md) |
| D-02 | A/B slots; the journal record is the only commit point; journal first, then erase. | [ADR-0002](docs/adr/0002-ab-slots-and-journal-commit-point.md) |
| D-03 | Signed image: signature over the header, header carries the payload digest; authenticate before trusting any field; verify at download and at every boot. | [ADR-0003](docs/adr/0003-signed-image-format.md) |
| D-04 | Trial boots with confirmation; the anti-rollback floor rises at confirmation. | [ADR-0004](docs/adr/0004-trial-boot-and-anti-rollback.md) |
| D-05 | SecurityAccess with HMAC-SHA256, per-ECU keys and a persisted attempt counter. | [ADR-0005](docs/adr/0005-security-access.md) |
| D-06 | A user-space virtual CAN bus using the SocketCAN wire layout, plus a real SocketCAN backend. | [ADR-0006](docs/adr/0006-virtual-can-bus.md) |
| D-07 | The tester is built on independent open-source stacks, not on this project's own protocol code. | [ADR-0007](docs/adr/0007-independent-tester-stack.md) |

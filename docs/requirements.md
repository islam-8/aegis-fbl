# Software requirements

Requirements are written so that each one can be verified by an automated test.
Every test carries the identifiers it verifies (`// @verifies SWR-...` in C++,
`@pytest.mark.verifies("SWR-...")` in Python). `tools/trace_check.py` fails the build if a
requirement has no test or a test names an unknown requirement; the generated matrix is
[traceability.md](traceability.md).

| ID | Requirement |
|----|-------------|
| SWR-UPD-001 | An image shall be activated or booted only if the ECDSA P-256 signature over its header and the SHA-256 digest of its payload are valid. |
| SWR-UPD-002 | An image built for a different hardware ID shall be rejected. |
| SWR-UPD-003 | An image whose security version is below the stored minimum shall be rejected. The minimum shall rise only when an image is confirmed, never at download or activation. |
| SWR-UPD-004 | An update shall never erase or program the confirmed slot. |
| SWR-UPD-005 | Loss of power at any flash operation of an update, or of the boot that follows it, shall leave the ECU able to boot a verified image, and the update shall be repeatable. |
| SWR-UPD-006 | A newly activated image shall be booted on trial at most three times and rolled back automatically if it is not confirmed. |
| SWR-UPD-007 | The boot journal shall ignore torn and corrupted records and use the newest valid one, including across sector compaction. |
| SWR-UPD-008 | If no valid application exists the ECU shall stay in the bootloader and accept reprogramming. |
| SWR-DIA-001 | Negative responses shall follow the ISO 14229-1 precedence: service, session, security, message length, sub-function. |
| SWR-DIA-002 | For functionally addressed requests the NRCs 0x11, 0x12, 0x31, 0x7E and 0x7F shall not be sent; suppressPosRspMsgIndicationBit shall be honoured. |
| SWR-DIA-003 | A non-default session shall end after 5 s without requests (S3) and every session change shall lock security access. |
| SWR-DIA-004 | Long operations shall be answered with NRC 0x78 and other requests meanwhile rejected with NRC 0x21. |
| SWR-DIA-005 | The programming session shall be entered through the extended session, and erasing shall require a fingerprint written in the same session. |
| SWR-DIA-006 | TransferData shall verify the block sequence counter including its wrap-around, acknowledge a repeated block without writing it twice and assemble unaligned blocks into flash phrases. |
| SWR-DIA-007 | DTCs shall be recorded for failed verification, rollback, integrity failure and security lockout; they shall be readable (0x19), clearable (0x14) and gated by ControlDTCSetting. |
| SWR-DIA-008 | CommunicationControl shall silence the application's normal communication until the default session returns. |
| SWR-DIA-009 | Physical requests shall be answered within P2server_max (50 ms). |
| SWR-SEC-001 | Programming services shall require SecurityAccess: HMAC-SHA256 over a random single-use seed with a per-ECU key; an all-zero seed shall never be issued. |
| SWR-SEC-002 | After three wrong keys further attempts shall be delayed by 10 s. The attempt counter shall be stored before a key is judged and shall survive power cycles. |
| SWR-TP-001 | The transport layer shall segment and reassemble messages up to 4095 bytes on CAN and CAN FD, honouring BlockSize and STmin. |
| SWR-TP-002 | The transport layer shall recover from timeouts, wrong sequence numbers, overflow, excessive wait frames and malformed frames. |
| SWR-TP-003 | A functional single frame shall not disturb an ongoing physical segmented reception. |
| SWR-PLT-001 | Factory identity and trust anchors shall be write-once and integrity protected. |
| SWR-PLT-002 | The flash model shall enforce erase-before-program phrase semantics, so that software violating them fails in test. |
| SWR-PLT-003 | The cryptographic adapter shall pass known-answer tests. |

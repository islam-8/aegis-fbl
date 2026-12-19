# ADR-0003: Signed image format and verification order

Status: accepted (D-03)

## Context
The image arrives over a diagnostic connection that an attacker may reach, and sits in flash
that may be modified afterwards.

## Decision
A 128 byte header (little-endian, explicit field offsets, no struct overlays) followed by the payload.
The header holds hardware ID, software version, security version, payload size and the SHA-256 of the
payload. The ECDSA P-256 signature covers the first 64 header bytes, hence the digest, hence the payload.

Verification order: structural header checks (with an overflow-safe size check), then the signature,
and only then the hardware ID and the security version. The payload is hashed in 8 KiB steps so
verification can run cooperatively, and is repeated at every boot of the image.

## Consequences
- No header field influences control flow before it is authenticated.
- A flash modification after download is caught at the next boot (time-of-check/time-of-use).
- One signature and one hash per image: verification cost is dominated by hashing.
- Not provided: confidentiality of the firmware, signature agility, chained certificates.

Verified by: `BootUpdate.VerificationRejectsInvalidImages`, `ImageHeader.*`, `test_unauthentic_or_unsuitable_image_is_rejected`.

# ADR-0002: A/B slots with a journaled commit point

Status: accepted (D-02)

## Context
An interrupted update must never leave the ECU without a bootable image (UNECE R156 expects
updates that do not leave the vehicle in an unsafe state; ISO 24089 asks for recoverability).

## Decision
Two application slots. The update writes only the slot that is not confirmed. All state lives in a
journal of 48 byte records (magic, sequence, slots, trial, floor, DTCs, fingerprint, CRC-32) over
two 4 KiB sectors:

- A record is appended to the next erased position; the newest valid record (highest sequence) wins.
- When a sector is full, the *other* sector is erased and receives the next record. The newest record
  stays in the full sector until its successor exists, so no moment exists without a valid record.
- A torn record fails its CRC and is skipped. Its position is consumed, never rewritten (ECC flash).
- Activating an update is one record: `trial_slot = target`. That is the commit point.
- The target slot is marked empty in the journal before its first sector is erased.

## Consequences
- Every power-loss position leaves either the old state or the new state. This is checked at every flash operation (306 cut points per scenario), also with compaction at three different steps.
- Flash wear is spread over 85 records per sector instead of rewriting one structure.
- Read cost at boot: one scan of two sectors.

Alternatives rejected: a single mutable status word (cannot be updated atomically on ECC flash);
copying the old image to a backup slot (doubles the write window and needs a copy that can itself be interrupted).

Verified by: `Journal.*`, `PowerFail.*`, `BootUpdate.UpdateNeverTouchesTheConfirmedSlot`.

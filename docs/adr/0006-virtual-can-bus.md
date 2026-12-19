# ADR-0006: Virtual CAN bus

Status: accepted (D-06)

## Context
The project must run for anyone on a standard Linux machine. SocketCAN's `vcan` needs root and a
kernel module that some hosts (containers, hosted CI images, VMs) do not have.

## Decision
Two interchangeable backends behind `vbus.h`:

- `unix:<path>`: an `AF_UNIX`/`SOCK_SEQPACKET` broadcast bus. No privileges, no kernel module. Each datagram is a Linux `struct can_frame` (16 bytes, classic) or `struct canfd_frame` (72 bytes, CAN FD), exactly what SocketCAN carries. Every client sees every other client's frames, like a real bus.
- `socketcan:<interface>`: Linux SocketCAN with CAN FD enabled, for `vcan0` or real hardware.

## Consequences
- Tests and the demo are root-free and deterministic; the same tester code (`bus.py`) speaks either backend.
- A frame dropped because a client does not read is dropped, as a CAN controller overrun would.
- The unix bus does not model arbitration, bit timing or error frames.

Verified by: the whole integration suite on `unix:`; the CI job `socketcan` runs it on `vcan0`.

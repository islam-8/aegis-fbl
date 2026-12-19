"""CAN access for the tester: the virtual ECU's unix bus or Linux SocketCAN."""
from __future__ import annotations

import select
import socket
import struct
from dataclasses import dataclass

CAN_FRAME = struct.Struct("=IB3x8s")      # struct can_frame
CANFD_FRAME = struct.Struct("=IBB2x64s")  # struct canfd_frame
CANFD_FDF = 0x04
NON_DATA_FLAGS = 0xE0000000               # extended, remote and error frames


@dataclass(frozen=True)
class Frame:
    can_id: int
    data: bytes
    fd: bool = False


def encode(frame: Frame) -> bytes:
    if frame.fd:
        return CANFD_FRAME.pack(frame.can_id, len(frame.data), CANFD_FDF, frame.data)
    return CAN_FRAME.pack(frame.can_id, len(frame.data), frame.data)


def decode(raw: bytes) -> Frame | None:
    if len(raw) == CAN_FRAME.size:
        can_id, length, data = CAN_FRAME.unpack(raw)
        fd = False
    elif len(raw) == CANFD_FRAME.size:
        can_id, length, _flags, data = CANFD_FRAME.unpack(raw)
        fd = True
    else:
        return None
    if can_id & NON_DATA_FLAGS:
        return None
    return Frame(can_id, data[:length], fd)


class CanBus:
    """'unix:<path>' or 'socketcan:<interface>'."""

    def __init__(self, spec: str):
        kind, _, target = spec.partition(":")
        if kind == "unix" and target:
            self._socket = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            self._socket.connect(target)
        elif kind == "socketcan" and target:
            self._socket = socket.socket(socket.AF_CAN, socket.SOCK_RAW, socket.CAN_RAW)
            self._socket.setsockopt(socket.SOL_CAN_RAW, socket.CAN_RAW_FD_FRAMES, 1)
            self._socket.bind((target,))
        else:
            raise ValueError(f"unknown bus '{spec}' (use unix:<path> or socketcan:<interface>)")

    def send(self, frame: Frame) -> None:
        self._socket.send(encode(frame))

    def recv(self, timeout: float) -> Frame | None:
        ready, _, _ = select.select([self._socket], [], [], timeout)
        if not ready:
            return None
        raw = self._socket.recv(CANFD_FRAME.size)
        if not raw:
            raise ConnectionError("the bus was closed")
        return decode(raw)

    def close(self) -> None:
        self._socket.close()

    def __enter__(self) -> "CanBus":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

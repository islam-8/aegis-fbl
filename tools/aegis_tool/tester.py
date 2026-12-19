"""Diagnostic tester built on the independent udsoncan and can-isotp stacks."""
from __future__ import annotations

import struct
import time
from dataclasses import dataclass

import isotp
import udsoncan
from udsoncan.client import Client
from udsoncan.configs import default_client_config
from udsoncan.connections import PythonIsoTpConnection

from . import keys
from .bus import CanBus, Frame

REQUEST_ID = 0x7E0
RESPONSE_ID = 0x7E8
FUNCTIONAL_ID = 0x7DF
HEARTBEAT_ID = 0x3A0

DID_BOOT_SOFTWARE_ID = 0xF180
DID_APPLICATION_SOFTWARE_ID = 0xF181
DID_FINGERPRINT = 0xF184
DID_ACTIVE_SESSION = 0xF186
DID_SERIAL = 0xF18C
DID_VIN = 0xF190
DID_BOOT_STATUS = 0xFD00
ALL_DIDS = (DID_BOOT_SOFTWARE_ID, DID_APPLICATION_SOFTWARE_ID, DID_FINGERPRINT,
            DID_ACTIVE_SESSION, DID_SERIAL, DID_VIN, DID_BOOT_STATUS)

NO_SLOT = 0xFF
BOOT_STATUS_LAYOUT = struct.Struct(">8BII")


class RawCodec(udsoncan.DidCodec):
    """Data identifiers are exchanged as raw bytes of variable length."""

    def encode(self, value):
        return bytes(value)

    def decode(self, payload):
        return bytes(payload)

    def __len__(self):
        raise udsoncan.DidCodec.ReadAllRemainingData


@dataclass(frozen=True)
class BootStatus:
    in_application: bool
    running_slot: int
    confirmed_slot: int
    trial_slot: int
    attempts_left: int
    slot_a: int
    slot_b: int
    failed_attempts: int
    min_security_version: int
    sw_version: int

    @classmethod
    def parse(cls, data: bytes) -> "BootStatus":
        mode, *fields = BOOT_STATUS_LAYOUT.unpack(data)
        return cls(mode == 1, *fields)


class Tester:
    """Context manager around one ECU on one bus.

    Response timing is supervised generously here so that a loaded CI runner
    does not cause false failures; P2 compliance has its own test.
    """

    __test__ = False  # not a pytest test class, despite the name

    def __init__(self, bus_spec: str, *, can_fd: bool = False):
        self.bus_spec = bus_spec
        self.can_fd = can_fd
        self.ecu_key: bytes | None = None
        self.bus: CanBus
        self.client: Client

    def __enter__(self) -> "Tester":
        self.bus = CanBus(self.bus_spec)
        address = isotp.Address(isotp.AddressingMode.Normal_11bits, txid=REQUEST_ID,
                                rxid=RESPONSE_ID)
        params = {"stmin": 0, "blocksize": 8, "tx_padding": 0xCC, "can_fd": self.can_fd,
                  "tx_data_length": 64 if self.can_fd else 8,
                  "rx_flowcontrol_timeout": 1000, "rx_consecutive_frame_timeout": 1000}
        layer = isotp.TransportLayer(rxfn=self._receive, txfn=self._transmit, address=address,
                                     params=params)
        config = dict(default_client_config)
        config.update(security_algo=self._security_algorithm,
                      data_identifiers={did: RawCodec for did in ALL_DIDS},
                      use_server_timing=False, p2_timeout=2.0, p2_star_timeout=6.0,
                      request_timeout=30.0)
        self.client = Client(PythonIsoTpConnection(layer), config=config)
        self.client.open()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.client.close()
        self.bus.close()

    def _receive(self, timeout: float) -> isotp.CanMessage | None:
        try:
            frame = self.bus.recv(timeout)
        except OSError:  # the ECU went away: behave like a silent bus
            time.sleep(timeout)
            return None
        if frame is None or frame.can_id != RESPONSE_ID:
            return None
        return isotp.CanMessage(arbitration_id=frame.can_id, dlc=len(frame.data),
                                data=bytearray(frame.data), is_fd=frame.fd)

    def _transmit(self, message: isotp.CanMessage) -> None:
        self.bus.send(Frame(message.arbitration_id, bytes(message.data), message.is_fd))

    def _security_algorithm(self, level: int, seed: bytes, params: object) -> bytes:
        if self.ecu_key is None:
            raise RuntimeError("no SecurityAccess key loaded")
        return keys.security_access_key(self.ecu_key, level, seed)

    def read(self, did: int) -> bytes:
        return self.client.read_data_by_identifier(did).service_data.values[did]

    def boot_status(self) -> BootStatus:
        return BootStatus.parse(self.read(DID_BOOT_STATUS))

    def dtcs(self) -> list[tuple[int, int]]:
        response = self.client.get_dtc_by_status_mask(0x09)
        return [(dtc.id, dtc.status.get_byte_as_int()) for dtc in response.service_data.dtcs]

    def functional(self, payload: bytes) -> None:
        """Sends a single frame on the functional (broadcast) identifier."""
        if not 1 <= len(payload) <= 7:
            raise ValueError("functional requests are single frames of 1..7 bytes")
        data = bytes([len(payload)]) + payload.ljust(7, b"\xCC")
        self.bus.send(Frame(FUNCTIONAL_ID, data))

    def raw_request(self, payload: bytes, timeout: float = 2.0) -> bytes | None:
        """Sends exactly these bytes and returns the final response, if any."""
        connection = self.client.conn
        connection.empty_rxqueue()
        connection.send(payload)
        while True:
            response = connection.wait_frame(timeout=timeout)
            if response is None:
                return None
            if not (len(response) == 3 and response[0] == 0x7F and response[2] == 0x78):
                return bytes(response)

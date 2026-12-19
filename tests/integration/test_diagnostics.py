"""Protocol behaviour observed from outside the ECU."""
import time

import pytest

from aegis_tool.bus import CanBus, Frame
from aegis_tool.tester import (DID_ACTIVE_SESSION, DID_APPLICATION_SOFTWARE_ID,
                               DID_BOOT_SOFTWARE_ID, DID_SERIAL, DID_VIN, HEARTBEAT_ID,
                               REQUEST_ID, RESPONSE_ID)

PADDING = b"\xCC"


def single_frame(payload: bytes) -> Frame:
    return Frame(REQUEST_ID, bytes([len(payload)]) + payload.ljust(7, PADDING))


def collect(bus: CanBus, can_id: int, seconds: float) -> list[bytes]:
    frames, deadline = [], time.monotonic() + seconds
    while time.monotonic() < deadline:
        frame = bus.recv(0.02)
        if frame is not None and frame.can_id == can_id:
            frames.append(frame.data)
    return frames


def test_identification_data(tester):
    assert tester.read(DID_VIN) == b"AEGSFBL0000000001"
    assert tester.read(DID_SERIAL).rstrip(b"\0") == b"AEGIS-SN-0001"
    assert tester.read(DID_BOOT_SOFTWARE_ID) == b"AEGIS-FBL 1.0.0"
    assert tester.read(DID_APPLICATION_SOFTWARE_ID) == bytes.fromhex("00010000")


@pytest.mark.verifies("SWR-DIA-005", "SWR-DIA-001")
def test_programming_session_is_not_reachable_from_default(tester):
    assert tester.raw_request(b"\x10\x02") == bytes.fromhex("7f107e")


@pytest.mark.verifies("SWR-DIA-003")
def test_silent_tester_loses_its_session(tester):
    tester.client.change_session(3)
    time.sleep(5.4)
    assert tester.read(DID_ACTIVE_SESSION) == b"\x01"


@pytest.mark.verifies("SWR-DIA-003", "SWR-DIA-002")
def test_functional_tester_present_keeps_the_session(tester):
    tester.client.change_session(3)
    for _ in range(3):
        time.sleep(2.0)
        tester.functional(b"\x3E\x80")
    assert tester.read(DID_ACTIVE_SESSION) == b"\x03"


@pytest.mark.verifies("SWR-DIA-002")
def test_broadcast_requests_for_unsupported_services_are_silent(ecu):
    with CanBus(ecu.bus) as bus:
        for payload in (b"\xBA", b"\x22\x12\x34", b"\x27\x11"):
            bus.send(Frame(0x7DF, single_frame(payload).data))
        assert collect(bus, RESPONSE_ID, 0.3) == []
        bus.send(Frame(0x7DF, single_frame(b"\x3E\x00").data))
        assert collect(bus, RESPONSE_ID, 0.3)[0][:3] == bytes.fromhex("027e00")


@pytest.mark.verifies("SWR-DIA-008")
def test_communication_control_silences_the_application(ecu, tester):
    with CanBus(ecu.bus) as bus:
        assert len(collect(bus, HEARTBEAT_ID, 0.5)) >= 3
    tester.client.change_session(3)
    tester.client.communication_control(control_type=3, communication_type=1)
    with CanBus(ecu.bus) as bus:
        assert collect(bus, HEARTBEAT_ID, 0.5) == []


@pytest.mark.verifies("SWR-DIA-009")
def test_physical_requests_are_answered_within_p2(ecu):
    latencies = []
    with CanBus(ecu.bus) as bus:
        for _ in range(50):
            start = time.monotonic()
            bus.send(single_frame(b"\x3E\x00"))
            while True:
                frame = bus.recv(1.0)
                assert frame is not None, "no response"
                if frame.can_id == RESPONSE_ID:
                    break
            latencies.append((time.monotonic() - start) * 1000.0)
            assert frame.data[:3] == bytes.fromhex("027e00"), "not the TesterPresent response"
    print(f"round trip: median {sorted(latencies)[25]:.2f} ms, max {max(latencies):.2f} ms")
    assert max(latencies) < 50.0


@pytest.mark.verifies("SWR-TP-002")
def test_broken_transport_traffic_does_not_upset_the_ecu(ecu, tester):
    with CanBus(ecu.bus) as bus:
        bus.send(Frame(REQUEST_ID, bytes.fromhex("1040360102030405")))  # first frame
        bus.send(Frame(REQUEST_ID, bytes.fromhex("2700000000000000")))  # wrong sequence
        for junk in ("00", "ff" * 8, "300000", "21", "1fff000000000000", "0f"):
            bus.send(Frame(REQUEST_ID, bytes.fromhex(junk)))
    assert tester.read(DID_VIN) == b"AEGSFBL0000000001"
    assert ecu.process.poll() is None

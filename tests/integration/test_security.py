"""Attacks and faulty releases that the ECU has to withstand."""
import pytest
from udsoncan.exceptions import NegativeResponseException

from aegis_tool import image as images
from aegis_tool.flasher import FlashError, enter_programming_session, flash
from aegis_tool.keys import generate_key_set, load_private_key
from aegis_tool.tester import Tester

WRONG_KEY = bytes([0x27, 0x12]) + bytes(16)


def quiet(_line: str) -> None:
    pass


def install(ecu, tester, firmware):
    return flash(tester, firmware, master_key=ecu.backend.master, log=quiet).status


def assert_still_on_factory_software(tester, dtc: int):
    status = tester.boot_status()
    assert status.in_application and status.sw_version == 0x010000
    assert dtc in [code for code, _ in tester.dtcs()]


@pytest.mark.verifies("SWR-SEC-001")
def test_programming_is_impossible_without_security_access(tester):
    enter_programming_session(tester, quiet)
    erase = bytes.fromhex("3101ff000001000000001000")
    assert tester.raw_request(erase) == bytes.fromhex("7f3133")


@pytest.mark.verifies("SWR-SEC-001")
def test_key_of_a_different_ecu_is_refused(ecu, tester):
    enter_programming_session(tester, quiet)
    tester.ecu_key = ecu.backend.ecu_key("AEGIS-SN-0002")
    with pytest.raises(NegativeResponseException) as refused:
        tester.client.unlock_security_access(0x11)
    assert refused.value.response.code == 0x35


@pytest.mark.verifies("SWR-SEC-002")
def test_lockout_cannot_be_reset_by_removing_power(ecu):
    with Tester(ecu.bus) as tester:
        enter_programming_session(tester, quiet)
        for expected in (0x35, 0x35, 0x36):
            assert tester.raw_request(b"\x27\x11")[0] == 0x67
            assert tester.raw_request(WRONG_KEY) == bytes([0x7F, 0x27, expected])
        assert tester.raw_request(b"\x27\x11") == bytes.fromhex("7f2737")
    ecu.kill()
    ecu.start()
    with Tester(ecu.bus) as tester:
        enter_programming_session(tester, quiet)
        assert tester.raw_request(b"\x27\x11") == bytes.fromhex("7f2737")


def tampered(ecu, tmp_path):
    firmware = bytearray(ecu.backend.image("1.1.0", 2))
    firmware[-1] ^= 0x01
    return bytes(firmware)


def foreign_signature(ecu, tmp_path):
    generate_key_set(tmp_path)
    return ecu.backend.image("1.1.0", 2, key=load_private_key(tmp_path / "signing_key.pem"))


def other_hardware(ecu, tmp_path):
    return ecu.backend.image("1.1.0", 2, hw_id=0x00B20002)


@pytest.mark.verifies("SWR-UPD-001", "SWR-UPD-002", "SWR-DIA-007")
@pytest.mark.parametrize("build, reason", [
    (tampered, "digest mismatch"),
    (foreign_signature, "bad signature"),
    (other_hardware, "wrong hardware"),
])
def test_unauthentic_or_unsuitable_image_is_rejected(ecu, tester, tmp_path, build, reason):
    with pytest.raises(FlashError, match=reason):
        install(ecu, tester, build(ecu, tmp_path))
    assert_still_on_factory_software(tester, 0x060200)


@pytest.mark.verifies("SWR-UPD-003")
def test_downgrade_below_the_security_floor_is_refused(ecu, tester):
    install(ecu, tester, ecu.backend.image("1.1.0", 2))
    with pytest.raises(FlashError, match="rollback refused"):
        install(ecu, tester, ecu.backend.image("1.0.0", 1))
    assert tester.boot_status().sw_version == 0x010100


@pytest.mark.verifies("SWR-UPD-006", "SWR-DIA-007", "SWR-UPD-003")
def test_release_that_crashes_is_rolled_back_automatically(ecu, tester):
    broken = ecu.backend.image("2.0.0", 5, behaviour=images.CRASH_ON_STARTUP)
    with pytest.raises(FlashError, match="rolled back"):
        install(ecu, tester, broken)
    assert_still_on_factory_software(tester, 0x1F0100)
    assert tester.boot_status().min_security_version == 1, "floor must not move"
    assert ecu.log().count("failed start-up") == 3

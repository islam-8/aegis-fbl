"""Update campaigns against the virtual ECU, driven through udsoncan and can-isotp."""
import pytest

from aegis_tool.flasher import (DOWNLOAD_ADDRESS, ROUTINE_ERASE_MEMORY, enter_programming_session,
                                flash)
from aegis_tool.tester import DID_FINGERPRINT, NO_SLOT, Tester
from udsoncan import MemoryLocation


def quiet(_line: str) -> None:
    pass


def install(ecu, tester, firmware):
    return flash(tester, firmware, master_key=ecu.backend.master, log=quiet).status


@pytest.mark.verifies("SWR-UPD-001", "SWR-UPD-006", "SWR-UPD-003")
def test_update_is_confirmed_and_raises_the_security_floor(ecu, tester):
    status = install(ecu, tester, ecu.backend.image("1.1.0", 2))
    assert status.sw_version == 0x010100
    assert (status.running_slot, status.confirmed_slot, status.trial_slot) == (1, 1, NO_SLOT)
    assert status.min_security_version == 2
    assert "CONFIRMED" in ecu.log()


@pytest.mark.verifies("SWR-UPD-004")
def test_consecutive_updates_alternate_between_the_slots(ecu, tester):
    assert install(ecu, tester, ecu.backend.image("1.1.0", 1)).running_slot == 1
    status = install(ecu, tester, ecu.backend.image("1.2.0", 1))
    assert (status.running_slot, status.sw_version) == (0, 0x010200)


@pytest.mark.verifies("SWR-TP-001")
def test_update_over_can_fd(make_ecu):
    ecu = make_ecu("--fd", "--trace")
    with Tester(ecu.bus, can_fd=True) as tester:
        status = install(ecu, tester, ecu.backend.image("1.1.0", 2, size=20000))
    assert status.sw_version == 0x010100
    assert "rx 7E0 [64]" in ecu.log(), "transfer did not use CAN FD frames"


@pytest.mark.verifies("SWR-UPD-005")
def test_supply_loss_during_download_keeps_the_old_software(ecu):
    firmware = ecu.backend.image("1.1.0", 2, size=32768)
    with Tester(ecu.bus) as tester:
        tester.ecu_key = ecu.backend.ecu_key()
        enter_programming_session(tester, quiet)
        client = tester.client
        client.unlock_security_access(0x11)
        client.write_data_by_identifier(DID_FINGERPRINT, bytes(16))
        client.start_routine(ROUTINE_ERASE_MEMORY,
                             data=DOWNLOAD_ADDRESS.to_bytes(4, "big")
                             + len(firmware).to_bytes(4, "big"))
        client.request_download(MemoryLocation(DOWNLOAD_ADDRESS, len(firmware),
                                               address_format=32, memorysize_format=32))
        for number in range(1, 11):  # about a third of the image
            client.transfer_data(number, firmware[(number - 1) * 1024:number * 1024])
        ecu.kill()

    ecu.start()
    with Tester(ecu.bus) as tester:
        status = tester.boot_status()
        assert status.in_application and status.sw_version == 0x010000
        assert install(ecu, tester, firmware).sw_version == 0x010100


@pytest.mark.verifies("SWR-UPD-008", "SWR-UPD-001")
def test_corrupted_application_leaves_a_reprogrammable_bootloader(ecu):
    ecu.stop()
    image = bytearray(ecu.flash.read_bytes())
    image[0x3000 + 500] ^= 0x01  # one flipped bit in slot A
    ecu.flash.write_bytes(image)
    ecu.start()
    with Tester(ecu.bus) as tester:
        status = tester.boot_status()
        assert not status.in_application and status.sw_version == 0
        assert install(ecu, tester, ecu.backend.image("1.1.0", 2)).sw_version == 0x010100

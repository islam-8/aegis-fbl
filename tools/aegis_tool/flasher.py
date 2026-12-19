"""Reprogramming sequence: pre-programming, programming and verification."""
from __future__ import annotations

import struct
import time
from dataclasses import dataclass
from typing import Callable

from udsoncan import MemoryLocation

from . import image as images
from . import keys
from .tester import DID_FINGERPRINT, DID_SERIAL, NO_SLOT, BootStatus, Tester

SESSION_PROGRAMMING = 2
SESSION_EXTENDED = 3
SECURITY_LEVEL = 0x11
DOWNLOAD_ADDRESS = 0x00010000
ROUTINE_ERASE_MEMORY = 0xFF00
ROUTINE_CHECK_DEPENDENCIES = 0xFF01
ROUTINE_CHECK_MEMORY = 0x0202
HARD_RESET = 1
VERIFY_RESULTS = {0: "OK", 1: "bad header", 2: "wrong hardware", 3: "rollback refused",
                  4: "digest mismatch", 5: "bad signature", 6: "flash error", 7: "wrong state"}


class FlashError(RuntimeError):
    """The ECU did not end up running the new software."""


@dataclass(frozen=True)
class Outcome:
    status: BootStatus
    seconds: float


def wait_for_application(tester: Tester, timeout: float = 10.0) -> BootStatus:
    """Polls until an application runs with no trial pending."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        time.sleep(0.1)
        status = tester.boot_status()
        if status.in_application and status.trial_slot == NO_SLOT:
            return status
    raise FlashError("the ECU did not settle on an application")


def _routine_status(tester: Tester, routine: int) -> int:
    return tester.client.start_routine(routine).service_data.routine_status_record[0]


def enter_programming_session(tester: Tester, log: Callable[[str], None]) -> None:
    client = tester.client
    if tester.boot_status().in_application:
        log("pre-programming: extended session, DTC recording and normal communication off")
        client.change_session(SESSION_EXTENDED)
        client.control_dtc_setting(2)
        client.communication_control(control_type=3, communication_type=1)
    log("programming session (the ECU restarts into the bootloader)")
    client.change_session(SESSION_PROGRAMMING)


def transfer(tester: Tester, firmware: bytes, log: Callable[[str], None]) -> None:
    """Fingerprint, erase, RequestDownload, TransferData and RequestTransferExit."""
    client = tester.client
    client.write_data_by_identifier(DID_FINGERPRINT, b"AEGIS-TESTER".ljust(16))
    log("erasing the inactive slot")
    client.start_routine(ROUTINE_ERASE_MEMORY,
                         data=struct.pack(">II", DOWNLOAD_ADDRESS, len(firmware)))
    response = client.request_download(MemoryLocation(
        address=DOWNLOAD_ADDRESS, memorysize=len(firmware), address_format=32,
        memorysize_format=32))
    size = response.service_data.max_length - 2
    blocks = [firmware[i:i + size] for i in range(0, len(firmware), size)]
    log(f"transferring {len(firmware)} bytes in {len(blocks)} blocks")
    for number, block in enumerate(blocks, start=1):
        client.transfer_data(number & 0xFF, block)
    client.request_transfer_exit()


def flash(tester: Tester, firmware: bytes, *, master_key: bytes,
          log: Callable[[str], None] = print) -> Outcome:
    header = images.parse_header(firmware)
    started = time.monotonic()
    client = tester.client
    tester.ecu_key = keys.derive_ecu_key(master_key, tester.read(DID_SERIAL))

    enter_programming_session(tester, log)
    log("security access")
    client.unlock_security_access(SECURITY_LEVEL)
    transfer(tester, firmware, log)

    result = _routine_status(tester, ROUTINE_CHECK_MEMORY)
    log(f"checkMemory: {VERIFY_RESULTS.get(result, result)}")
    if result == 0:
        result = _routine_status(tester, ROUTINE_CHECK_DEPENDENCIES)
    if result != 0:
        client.ecu_reset(HARD_RESET)  # back to the previous application
        raise FlashError(f"the ECU rejected the image: {VERIFY_RESULTS.get(result, result)}")

    log("activated, hard reset into the trial boot")
    client.ecu_reset(HARD_RESET)
    status = wait_for_application(tester)
    if status.sw_version != header.sw_version:
        raise FlashError("rolled back: the new software failed its trial, the ECU runs "
                         f"v{images.format_version(status.sw_version)}")
    return Outcome(status, time.monotonic() - started)

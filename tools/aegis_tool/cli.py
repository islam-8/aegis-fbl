"""Command line interface: python3 -m aegis_tool <command>."""
from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

from udsoncan.exceptions import NegativeResponseException, TimeoutException

from . import image as images
from . import keys
from .bus import CanBus
from .flasher import FlashError, flash
from .tester import DID_SERIAL, DID_VIN, NO_SLOT, Tester

SLOT_STATES = {0: "empty", 1: "verified", 2: "confirmed", 3: "rejected"}
DTC_NAMES = {0x060200: "P0602 control module programming error",
             0x060100: "P0601 memory checksum error",
             0x1F0100: "software rollback performed",
             0x1F0200: "security access lockout"}


def slot_name(slot: int) -> str:
    return "-" if slot == NO_SLOT else "AB"[slot]


def cmd_keygen(args: argparse.Namespace) -> int:
    keys.generate_key_set(args.out)
    print(f"wrote signing_key.pem, signing_pub.hex and sa_master.hex to {args.out}")
    return 0


def cmd_derive_key(args: argparse.Namespace) -> int:
    ecu_key = keys.derive_ecu_key(keys.read_hex(args.master), keys.serial_field(args.serial))
    args.out.write_text(ecu_key.hex() + "\n")
    print(f"derived the SecurityAccess key of ECU {args.serial}")
    return 0


def cmd_build_image(args: argparse.Namespace) -> int:
    version = images.parse_version(args.version)
    if args.payload:
        payload = args.payload.read_bytes()
    else:
        behaviour = images.CRASH_ON_STARTUP if args.behaviour == "crash" else images.HEALTHY
        payload = images.application_payload(args.size, behaviour=behaviour,
                                             label=f"{args.version}-{args.behaviour}")
    firmware = images.build_image(payload, hw_id=args.hw_id, sw_version=version,
                                  security_version=args.security_version,
                                  private_key=keys.load_private_key(args.key))
    args.out.write_bytes(firmware)
    print(f"{args.out}: v{args.version}, security version {args.security_version}, "
          f"{len(firmware)} bytes")
    return 0


def cmd_inspect(args: argparse.Namespace) -> int:
    firmware = args.image.read_bytes()
    header = images.parse_header(firmware)
    print(f"hardware id       0x{header.hw_id:08X}")
    print(f"software version  {images.format_version(header.sw_version)}")
    print(f"security version  {header.security_version}")
    print(f"payload           {header.payload_size} bytes")
    print(f"sha-256           {header.payload_sha256.hex()}")
    if args.pubkey:
        valid = images.verify_image(firmware, keys.load_public_key(args.pubkey))
        print(f"signature         {'valid' if valid else 'INVALID'}")
        return 0 if valid else 1
    return 0


def cmd_flash(args: argparse.Namespace) -> int:
    firmware = args.image.read_bytes()
    with Tester(args.bus, can_fd=args.can_fd) as tester:
        outcome = flash(tester, firmware, master_key=keys.read_hex(args.master),
                        log=lambda line: print(f"  {line}"))
    status = outcome.status
    print(f"SUCCESS: v{images.format_version(status.sw_version)} confirmed in slot "
          f"{slot_name(status.running_slot)} after {outcome.seconds:.1f} s")
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    with Tester(args.bus) as tester:
        status = tester.boot_status()
        vin = tester.read(DID_VIN).decode("ascii", "replace")
        serial = tester.read(DID_SERIAL).rstrip(b"\0").decode("ascii", "replace")
    mode = "application" if status.in_application else "bootloader"
    print(f"VIN / serial           {vin} / {serial}")
    print(f"mode                   {mode}")
    print(f"running                slot {slot_name(status.running_slot)}, "
          f"v{images.format_version(status.sw_version)}")
    print(f"confirmed / trial      {slot_name(status.confirmed_slot)} / "
          f"{slot_name(status.trial_slot)}")
    print(f"slot A / slot B        {SLOT_STATES[status.slot_a]} / {SLOT_STATES[status.slot_b]}")
    print(f"min security version   {status.min_security_version}")
    return 0


def cmd_dtc(args: argparse.Namespace) -> int:
    with Tester(args.bus) as tester:
        if args.clear:
            tester.client.clear_dtc()
            print("diagnostic trouble codes cleared")
            return 0
        stored = tester.dtcs()
    for code, status in stored:
        print(f"0x{code:06X}  status 0x{status:02X}  {DTC_NAMES.get(code, 'unknown')}")
    if not stored:
        print("no stored diagnostic trouble codes")
    return 0


def cmd_monitor(args: argparse.Namespace) -> int:
    started = time.monotonic()
    with CanBus(args.bus) as bus:
        while time.monotonic() - started < args.seconds:
            frame = bus.recv(0.1)
            if frame is not None:
                print(f"({time.monotonic() - started:9.6f}) {frame.can_id:03X} "
                      f"[{len(frame.data):2}] {frame.data.hex(' ').upper()}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="aegis_tool", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    def command(name, handler, **kwargs):
        sub = commands.add_parser(name, **kwargs)
        sub.set_defaults(handler=handler)
        return sub

    sub = command("keygen", cmd_keygen, help="create a development key set")
    sub.add_argument("--out", type=Path, required=True)

    sub = command("derive-key", cmd_derive_key, help="per-ECU SecurityAccess key")
    sub.add_argument("--master", type=Path, required=True)
    sub.add_argument("--serial", required=True)
    sub.add_argument("--out", type=Path, required=True)

    sub = command("build-image", cmd_build_image, help="create and sign a firmware image")
    sub.add_argument("--key", type=Path, required=True)
    sub.add_argument("--version", required=True)
    sub.add_argument("--security-version", type=int, required=True)
    sub.add_argument("--hw-id", type=lambda v: int(v, 0), default=images.DEFAULT_HW_ID)
    sub.add_argument("--size", type=int, default=32768, help="generated payload size")
    sub.add_argument("--behaviour", choices=("healthy", "crash"), default="healthy",
                     help="how the simulated application behaves at start-up")
    sub.add_argument("--payload", type=Path, help="sign this file instead of a generated one")
    sub.add_argument("--out", type=Path, required=True)

    sub = command("inspect", cmd_inspect, help="show and verify an image")
    sub.add_argument("image", type=Path)
    sub.add_argument("--pubkey", type=Path)

    sub = command("flash", cmd_flash, help="reprogram an ECU over UDS")
    sub.add_argument("--bus", required=True)
    sub.add_argument("--image", type=Path, required=True)
    sub.add_argument("--master", type=Path, required=True)
    sub.add_argument("--can-fd", action="store_true")

    for name, handler in (("status", cmd_status), ("dtc", cmd_dtc), ("monitor", cmd_monitor)):
        sub = command(name, handler)
        sub.add_argument("--bus", required=True)
        if name == "dtc":
            sub.add_argument("--clear", action="store_true")
        if name == "monitor":
            sub.add_argument("--seconds", type=float, default=2.0)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.handler(args)
    except (FlashError, NegativeResponseException, TimeoutException, ValueError, OSError) as error:
        print(f"FAILED: {error}", file=sys.stderr)
        return 1

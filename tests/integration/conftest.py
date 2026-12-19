"""Fixtures: each test gets a freshly provisioned virtual ECU process."""
from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from aegis_tool import image as images  # noqa: E402
from aegis_tool import keys  # noqa: E402
from aegis_tool.tester import Tester  # noqa: E402

VECU = Path(os.environ.get("AEGIS_BUILD_DIR", ROOT / "build")).resolve() / "vecu"
SERIAL = "AEGIS-SN-0001"
VIN = "AEGSFBL0000000001"


class Backend:
    """The OEM side: signing key, SecurityAccess master key and release builds."""

    def __init__(self, directory: Path):
        keys.generate_key_set(directory)
        self.directory = directory
        self.signing_key = keys.load_private_key(directory / "signing_key.pem")
        self.master = keys.read_hex(directory / "sa_master.hex")

    def image(self, version: str, security_version: int, *, behaviour: int = images.HEALTHY,
              size: int = 4096, hw_id: int = images.DEFAULT_HW_ID, key=None) -> bytes:
        payload = images.application_payload(size, behaviour=behaviour,
                                             label=f"{version}-{behaviour}")
        return images.build_image(payload, hw_id=hw_id,
                                  sw_version=images.parse_version(version),
                                  security_version=security_version,
                                  private_key=key or self.signing_key)

    def ecu_key(self, serial: str = SERIAL) -> bytes:
        return keys.derive_ecu_key(self.master, keys.serial_field(serial))


class VirtualEcu:
    def __init__(self, backend: Backend, options: tuple[str, ...] = ()):
        self.backend = backend
        self.options = options
        # AF_UNIX paths are limited to about 108 bytes, so keep this short.
        self.directory = Path(tempfile.mkdtemp(prefix="aegis-"))
        self.flash = self.directory / "flash.bin"
        # AEGIS_BUS=socketcan:vcan0 runs the same suite over Linux SocketCAN.
        self.bus = os.environ.get("AEGIS_BUS") or f"unix:{self.directory / 'can.sock'}"
        self.log_path = self.directory / "ecu.log"
        self.process: subprocess.Popen | None = None
        self._provision()

    def _provision(self) -> None:
        sa_key = self.directory / "sa.hex"
        sa_key.write_text(self.backend.ecu_key().hex())
        factory = self.directory / "factory.afw"
        factory.write_bytes(self.backend.image("1.0.0", 1))
        subprocess.run(
            [VECU, "provision", "--flash", self.flash, "--hw-id", hex(images.DEFAULT_HW_ID),
             "--serial", SERIAL, "--vin", VIN, "--pubkey",
             self.backend.directory / "signing_pub.hex", "--sa-key", sa_key,
             "--image", factory, "--slot-kib", "64"],
            check=True, capture_output=True)

    def log(self) -> str:
        return self.log_path.read_text() if self.log_path.exists() else ""

    def start(self) -> None:
        banners = self.log().count("listening on")
        with self.log_path.open("a") as log:
            self.process = subprocess.Popen(
                [VECU, "run", "--flash", self.flash, "--bus", self.bus, *self.options],
                stdout=log, stderr=subprocess.STDOUT)
        deadline = time.monotonic() + 10.0
        while self.log().count("listening on") == banners:
            if self.process.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError(f"vecu did not start:\n{self.log()}")
            time.sleep(0.01)

    def _end(self, how: int) -> None:
        process, self.process = self.process, None
        if process and process.poll() is None:
            process.send_signal(how)
            process.wait(timeout=10)
            if how == signal.SIGTERM and process.returncode != 0:
                # an orderly stop must end cleanly; sanitizer reports show up here
                raise RuntimeError(f"vecu exited with status {process.returncode}:\n{self.log()}")

    def stop(self) -> None:
        self._end(signal.SIGTERM)

    def kill(self) -> None:
        """Like removing the supply: no chance to tidy up."""
        self._end(signal.SIGKILL)

    def close(self) -> None:
        self.stop()
        shutil.rmtree(self.directory, ignore_errors=True)


@pytest.fixture(scope="session")
def backend(tmp_path_factory) -> Backend:
    assert VECU.exists(), f"build the project first: {VECU} is missing"
    return Backend(tmp_path_factory.mktemp("backend"))


@pytest.fixture
def make_ecu(backend):
    created: list[VirtualEcu] = []

    def factory(*options: str) -> VirtualEcu:
        instance = VirtualEcu(backend, options)
        created.append(instance)
        instance.start()
        return instance

    yield factory
    for instance in created:
        instance.close()


@pytest.fixture
def ecu(make_ecu) -> VirtualEcu:
    return make_ecu()


@pytest.fixture
def tester(ecu):
    with Tester(ecu.bus) as instance:
        instance.ecu_key = ecu.backend.ecu_key()
        yield instance


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    report = outcome.get_result()
    if report.when == "call" and report.failed and "ecu" in item.funcargs:
        report.sections.append(("virtual ECU log", item.funcargs["ecu"].log()))

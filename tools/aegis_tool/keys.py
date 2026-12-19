"""Keys. In production the signing key and the SecurityAccess master key live in an HSM."""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

ECU_KEY_LABEL = b"AegisFBL SecurityAccess v1"
SERIAL_LENGTH = 16


def _write_secret(path: Path, data: bytes) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(data)


def generate_key_set(directory: Path) -> None:
    """Writes signing_key.pem, signing_pub.hex and sa_master.hex."""
    directory.mkdir(parents=True, exist_ok=True)
    private = ec.generate_private_key(ec.SECP256R1())
    _write_secret(directory / "signing_key.pem", private.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    (directory / "signing_pub.hex").write_text(public_bytes(private.public_key()).hex() + "\n")
    _write_secret(directory / "sa_master.hex", (secrets.token_bytes(32).hex() + "\n").encode())


def public_bytes(public_key: ec.EllipticCurvePublicKey) -> bytes:
    return public_key.public_bytes(serialization.Encoding.X962,
                                   serialization.PublicFormat.UncompressedPoint)


def load_private_key(path: Path) -> ec.EllipticCurvePrivateKey:
    return serialization.load_pem_private_key(path.read_bytes(), password=None)


def load_public_key(path: Path) -> ec.EllipticCurvePublicKey:
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), read_hex(path))


def read_hex(path: Path) -> bytes:
    return bytes.fromhex(path.read_text().strip())


def serial_field(serial: str) -> bytes:
    data = serial.encode("ascii")
    if not 0 < len(data) <= SERIAL_LENGTH:
        raise ValueError(f"serial number must be 1..{SERIAL_LENGTH} ASCII characters")
    return data.ljust(SERIAL_LENGTH, b"\0")


def derive_ecu_key(master: bytes, serial: bytes) -> bytes:
    """One SecurityAccess key per ECU: a leaked unit key does not open the fleet."""
    return hmac.new(master, ECU_KEY_LABEL + serial, hashlib.sha256).digest()


def security_access_key(ecu_key: bytes, level: int, seed: bytes) -> bytes:
    return hmac.new(ecu_key, bytes([level]) + seed, hashlib.sha256).digest()[:16]

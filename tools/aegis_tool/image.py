"""Signed firmware image format (mirror of include/aegis/image.h)."""
from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

MAGIC = b"AFBL"
HEADER_VERSION = 1
HEADER_SIZE = 128
SIGNED_SIZE = 64
# magic, header version, header size, hw id, sw version, security version,
# payload size, 8 reserved bytes, payload digest
SIGNED_LAYOUT = struct.Struct("<4sHHIIII8x32s")

APP_MAGIC = b"APPD"
HEALTHY = 0
CRASH_ON_STARTUP = 1
DEFAULT_HW_ID = 0x00A10001


@dataclass(frozen=True)
class Header:
    hw_id: int
    sw_version: int
    security_version: int
    payload_size: int
    payload_sha256: bytes
    signature: bytes


def parse_version(text: str) -> int:
    parts = text.split(".")
    if len(parts) != 3 or not all(p.isdigit() and int(p) <= 255 for p in parts):
        raise ValueError(f"version must be MAJOR.MINOR.PATCH with parts 0..255, got '{text}'")
    major, minor, patch = (int(p) for p in parts)
    return (major << 16) | (minor << 8) | patch


def format_version(value: int) -> str:
    return f"{(value >> 16) & 0xFF}.{(value >> 8) & 0xFF}.{value & 0xFF}"


def application_payload(size: int, *, behaviour: int = HEALTHY, label: str = "app") -> bytes:
    """Deterministic stand-in application: a descriptor followed by filler."""
    if size < 16:
        raise ValueError("payload must be at least 16 bytes")
    payload = bytearray(APP_MAGIC + bytes([behaviour]) + bytes(11))
    counter = 0
    while len(payload) < size:
        payload += hashlib.sha256(f"{label}:{counter}".encode()).digest()
        counter += 1
    return bytes(payload[:size])


def build_image(payload: bytes, *, hw_id: int, sw_version: int, security_version: int,
                private_key: ec.EllipticCurvePrivateKey) -> bytes:
    signed = SIGNED_LAYOUT.pack(MAGIC, HEADER_VERSION, HEADER_SIZE, hw_id, sw_version,
                                security_version, len(payload),
                                hashlib.sha256(payload).digest())
    r, s = decode_dss_signature(private_key.sign(signed, ec.ECDSA(hashes.SHA256())))
    return signed + r.to_bytes(32, "big") + s.to_bytes(32, "big") + payload


def parse_header(image: bytes) -> Header:
    if len(image) < HEADER_SIZE:
        raise ValueError("image is shorter than its header")
    magic, version, size, hw_id, sw, security, length, digest = SIGNED_LAYOUT.unpack_from(image)
    if magic != MAGIC or version != HEADER_VERSION or size != HEADER_SIZE:
        raise ValueError("not an AegisFBL image")
    return Header(hw_id, sw, security, length, digest, image[SIGNED_SIZE:HEADER_SIZE])


def verify_image(image: bytes, public_key: ec.EllipticCurvePublicKey) -> bool:
    header = parse_header(image)
    payload = image[HEADER_SIZE:]
    if len(payload) != header.payload_size:
        return False
    if hashlib.sha256(payload).digest() != header.payload_sha256:
        return False
    signature = encode_dss_signature(int.from_bytes(header.signature[:32], "big"),
                                     int.from_bytes(header.signature[32:], "big"))
    try:
        public_key.verify(signature, image[:SIGNED_SIZE], ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return False
    return True

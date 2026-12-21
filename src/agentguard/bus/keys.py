"""Ed25519 keys for agents and the bus, encoded as base64url raw bytes."""

from __future__ import annotations

import base64
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from ..models import canonical_json


def b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def generate_keypair() -> tuple[str, str]:
    """Returns (private_key, public_key), both base64url raw 32 bytes."""
    key = Ed25519PrivateKey.generate()
    private = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                serialization.NoEncryption())
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return b64e(private), b64e(public)


def load_private(text: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(b64d(text))


def load_public(text: str) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(b64d(text))


def public_of(private: Ed25519PrivateKey) -> str:
    return b64e(private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))


def signing_bytes(envelope: dict[str, Any], exclude: tuple[str, ...]) -> bytes:
    return canonical_json({k: v for k, v in envelope.items() if k not in exclude}).encode("utf-8")


def sign(private: Ed25519PrivateKey, envelope: dict[str, Any], exclude: tuple[str, ...]) -> str:
    return b64e(private.sign(signing_bytes(envelope, exclude)))


def verify(public: Ed25519PublicKey, envelope: dict[str, Any], signature: str, exclude: tuple[str, ...]) -> bool:
    try:
        public.verify(b64d(signature), signing_bytes(envelope, exclude))
        return True
    except (InvalidSignature, ValueError):
        return False

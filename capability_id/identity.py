"""CapabilityID identity: a secp256k1 keypair is the identity.

Reference-speed, not constant-time crypto (see crypto.py). Research toy:
exported private keys are secrets -- anyone holding one *is* the identity.
"""

from __future__ import annotations

import base64
import secrets
from dataclasses import dataclass

from .crypto import N_ORDER, pubkey_from_private, sha256
from .crypto import sign as _sign


@dataclass(frozen=True)
class Identity:
    """A keypair. ``private_key`` is secret; ``public_key`` is the
    compressed 33-byte point."""

    private_key: int
    public_key: bytes

    def __post_init__(self) -> None:
        # Validates range and that the public key matches the private key.
        expected = pubkey_from_private(self.private_key)
        if bytes(self.public_key) != expected:
            raise ValueError("public_key does not match private_key")
        object.__setattr__(self, "public_key", expected)

    @classmethod
    def generate(cls) -> "Identity":
        """Create a fresh identity from the OS CSPRNG."""
        return cls.from_private(secrets.randbelow(N_ORDER - 1) + 1)

    @classmethod
    def from_private(cls, private_key: int) -> "Identity":
        """Build an identity from a private key int in [1, n-1]."""
        return cls(private_key=private_key, public_key=pubkey_from_private(private_key))

    @property
    def pub_hex(self) -> str:
        return self.public_key.hex()

    @property
    def id(self) -> str:
        """Stable short id: "cid1" + base32(sha256(pub)[:16]) lowercased,
        no padding."""
        digest = sha256(self.public_key)[:16]
        return "cid1" + base64.b32encode(digest).decode("ascii").lower().rstrip("=")

    def sign(self, msg: bytes) -> bytes:
        """Sign *msg*; returns the 64-byte Schnorr signature."""
        return _sign(self.private_key, msg)

    def export_private_hex(self) -> str:
        """SECRET: hex private key for demo export. Anyone with this
        string can impersonate the identity. Never share or log it."""
        return format(self.private_key, "064x")

    @classmethod
    def import_private_hex(cls, private_hex: str) -> "Identity":
        """Import an identity from an exported SECRET private-key hex."""
        if not isinstance(private_hex, str):
            raise ValueError("private key hex must be a string")
        try:
            value = int(private_hex.strip(), 16)
        except ValueError:
            raise ValueError("invalid private key hex") from None
        return cls.from_private(value)

    def to_dict(self) -> dict:
        """Demo export. Contains the SECRET private key, labelled as such."""
        return {
            "id": self.id,
            "public_key_hex": self.pub_hex,
            "private_key_hex_SECRET": self.export_private_hex(),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Identity":
        """Restore from :meth:`to_dict` output (contains a secret)."""
        if not isinstance(data, dict) or "private_key_hex_SECRET" not in data:
            raise ValueError("missing private_key_hex_SECRET")
        identity = cls.import_private_hex(data["private_key_hex_SECRET"])
        if "public_key_hex" in data and data["public_key_hex"] != identity.pub_hex:
            raise ValueError("public_key_hex does not match private key")
        return identity

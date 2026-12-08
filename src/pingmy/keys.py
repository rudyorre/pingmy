"""Deterministic NIST P-224 key derivation and Apple Offline Finding BLE framing."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import stat
import struct
import time
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec

from pingmy.codes import StatusCode

# Group order n of NIST P-224 (SECP224R1).
SECP224R1_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFF16A2E0B8F03E13DD29455C5C2A3D

DEFAULT_BUCKET_SECONDS = 6 * 3600  # 6-hour UTC buckets
DEFAULT_CONFIG_DIR = Path.home() / ".config" / "pingmy"
DEFAULT_SECRET_PATH = DEFAULT_CONFIG_DIR / "secret"
DEFAULT_ACCOUNT_PATH = DEFAULT_CONFIG_DIR / "account.json"

_DOMAIN_SEP = b"pingmy:v0:"
_SECRET_LEN = 32


@dataclass(frozen=True, slots=True)
class DerivedKey:
    """A derived P-224 keypair and its exact Apple Offline Finding BLE representation."""

    bucket: int
    code: StatusCode
    private_key_bytes: bytes  # 28-byte big-endian SECP224R1 private scalar
    adv_key_bytes: bytes  # 28-byte big-endian public key x-coordinate
    hashed_adv_key_bytes: bytes  # SHA-256(adv_key_bytes), Apple Find My lookup index

    @property
    def private_key_b64(self) -> str:
        return base64.b64encode(self.private_key_bytes).decode("ascii")

    @property
    def adv_key_b64(self) -> str:
        return base64.b64encode(self.adv_key_bytes).decode("ascii")

    @property
    def hashed_adv_key_b64(self) -> str:
        return base64.b64encode(self.hashed_adv_key_bytes).decode("ascii")

    @property
    def mac_bytes(self) -> bytes:
        """6-byte BLE Random Static Address in big-endian display order (top two bits = 11)."""
        return bytes([self.adv_key_bytes[0] | 0xC0]) + self.adv_key_bytes[1:6]

    @property
    def mac_address(self) -> str:
        return ":".join(f"{b:02X}" for b in self.mac_bytes)

    def ble_adv_payload(self, *, status: int = 0x00, hint: int = 0x00) -> bytes:
        """Build the 31-byte Apple Offline Finding BLE Advertising Data payload."""
        if not (0 <= status <= 0xFF and 0 <= hint <= 0xFF):
            raise ValueError("status and hint must be single bytes (0..255)")
        payload = bytes(
            [
                0x1E,  # AD element length (30 bytes follow)
                0xFF,  # AD type: Manufacturer Specific Data
                0x4C,
                0x00,  # Apple Inc. Company ID (0x004C little-endian)
                0x12,  # Apple Offline Finding payload type
                0x19,  # Offline Finding payload length (25 bytes follow)
                status,
                *self.adv_key_bytes[6:28],  # remaining 22 bytes of public key x-coord
                self.adv_key_bytes[0] >> 6,  # top 2 bits masked out in Random Static MAC
                hint,
            ]
        )
        assert len(payload) == 31
        return payload


def bucket_for_time(
    timestamp: float | None = None,
    *,
    bucket_seconds: int = DEFAULT_BUCKET_SECONDS,
) -> int:
    """Return the coarse UTC time bucket index for a Unix timestamp."""
    if bucket_seconds <= 0:
        raise ValueError("bucket_seconds must be positive")
    ts = time.time() if timestamp is None else timestamp
    if ts < 0:
        raise ValueError("timestamp must be non-negative")
    return int(ts // bucket_seconds)


def derive_key(secret: bytes, bucket: int, code: StatusCode) -> DerivedKey:
    """Deterministically derive a valid SECP224R1 Find My keypair for (bucket, code)."""
    if len(secret) < 16:
        raise ValueError("master secret must be at least 16 bytes")
    if bucket < 0:
        raise ValueError("bucket must be non-negative")

    msg = _DOMAIN_SEP + struct.pack(">QB", bucket, int(code))
    digest = hmac.new(secret, msg, hashlib.sha256).digest()
    # Map uniformly into [1, SECP224R1_ORDER - 1] so every derived scalar is valid.
    priv_int = (int.from_bytes(digest, "big") % (SECP224R1_ORDER - 1)) + 1
    priv_bytes = priv_int.to_bytes(28, "big")

    priv_key = ec.derive_private_key(priv_int, ec.SECP224R1())
    pub_x = priv_key.public_key().public_numbers().x.to_bytes(28, "big")
    hashed = hashlib.sha256(pub_x).digest()

    return DerivedKey(
        bucket=bucket,
        code=code,
        private_key_bytes=priv_bytes,
        adv_key_bytes=pub_x,
        hashed_adv_key_bytes=hashed,
    )


def derive_codebook(
    secret: bytes,
    bucket: int,
    codes: tuple[StatusCode, ...] | list[StatusCode] | None = None,
) -> list[DerivedKey]:
    """Derive keys for all (or selected) status codes in a single time bucket."""
    selected = list(StatusCode) if codes is None else list(codes)
    return [derive_key(secret, bucket, code) for code in selected]


def generate_secret() -> bytes:
    """Generate a cryptographically secure 32-byte master secret."""
    return secrets.token_bytes(_SECRET_LEN)


def write_secret_file(path: Path, secret: bytes, *, force: bool = False) -> Path:
    """Write base64-encoded master secret atomically with 0600 permissions."""
    path = path.expanduser()
    if path.exists() and not force:
        raise FileExistsError(f"Secret already exists at {path} (pass --force to overwrite)")
    if not path.parent.exists():
        path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)

    encoded = base64.b64encode(secret).decode("ascii") + "\n"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, encoded.encode("ascii"))
    finally:
        os.close(fd)
    os.chmod(path, 0o600)
    return path


def load_secret(path: Path | None = None) -> bytes:
    """Load master secret from PINGMY_SECRET env var or a 0600 secret file."""
    env_val = os.environ.get("PINGMY_SECRET", "").strip()
    if env_val and path is None:
        raw = base64.b64decode(env_val, validate=True)
        if len(raw) < 16:
            raise ValueError("PINGMY_SECRET must decode to at least 16 bytes")
        return raw

    secret_path = (path or DEFAULT_SECRET_PATH).expanduser()
    if not secret_path.exists():
        raise FileNotFoundError(
            f"Secret file not found at {secret_path}. Run `pingmy init` or set PINGMY_SECRET."
        )
    mode = stat.S_IMODE(secret_path.stat().st_mode)
    if mode & 0o077:
        raise PermissionError(
            f"Refusing to read world/group-accessible secret {secret_path} "
            f"(mode {oct(mode)}; run `chmod 600 {secret_path}`)"
        )
    text = secret_path.read_text(encoding="ascii").strip()
    raw = base64.b64decode(text, validate=True)
    if len(raw) < 16:
        raise ValueError(f"Secret at {secret_path} must decode to at least 16 bytes")
    return raw

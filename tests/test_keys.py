"""Tests for deterministic P-224 key derivation, BLE framing, and secret file security."""

from __future__ import annotations

import base64
import os
import stat
from pathlib import Path

import pytest

from pingmy.codes import StatusCode, parse_code
from pingmy.keys import (
    bucket_for_time,
    derive_codebook,
    derive_key,
    generate_secret,
    load_secret,
    write_secret_file,
)


def test_parse_code_by_name_and_hex() -> None:
    assert parse_code("isp_down") == StatusCode.ISP_DOWN
    assert parse_code("ISP-DOWN") == StatusCode.ISP_DOWN
    assert parse_code("0xfe") == StatusCode.TEST_PING
    assert parse_code("4") == StatusCode.VM_DOWN
    with pytest.raises(ValueError):
        parse_code("NOT_A_CODE")
    with pytest.raises(ValueError):
        parse_code("0x99")


def test_deterministic_unique_keys_and_over_the_air_reconstruction() -> None:
    secret = b"\x42" * 32
    k1 = derive_key(secret, 1000, StatusCode.ISP_DOWN)
    k1_again = derive_key(secret, 1000, StatusCode.ISP_DOWN)
    k2 = derive_key(secret, 1000, StatusCode.ROUTER_DOWN)
    k3 = derive_key(secret, 1001, StatusCode.ISP_DOWN)

    assert k1 == k1_again
    assert k1.adv_key_bytes != k2.adv_key_bytes
    assert k1.adv_key_bytes != k3.adv_key_bytes
    assert len(k1.private_key_bytes) == 28
    assert len(k1.adv_key_bytes) == 28
    assert len(k1.hashed_adv_key_bytes) == 32

    # Reconstruct the 28-byte P-224 public key exactly as a bystander iPhone does
    # from ONLY the BLE Random Static MAC address + 31-byte advertisement payload.
    for dk in derive_codebook(secret, 1000):
        mac = dk.mac_bytes
        adv = dk.ble_adv_payload()
        assert len(mac) == 6
        assert mac[0] & 0xC0 == 0xC0  # Random Static Address requirement
        assert len(adv) == 31
        assert adv[:6] == bytes([0x1E, 0xFF, 0x4C, 0x00, 0x12, 0x19])

        reconstructed_first_byte = (mac[0] & 0x3F) | ((adv[29] & 0x03) << 6)
        reconstructed_pub = bytes([reconstructed_first_byte]) + mac[1:6] + adv[7:29]
        assert reconstructed_pub == dk.adv_key_bytes


def test_bit_for_bit_parity_with_findmy_keypair() -> None:
    findmy = pytest.importorskip("findmy")
    secret = bytes(range(32))
    for dk in derive_codebook(secret, 80_000):
        kp = findmy.KeyPair(dk.private_key_bytes)
        assert dk.adv_key_bytes == kp.adv_key_bytes
        assert dk.hashed_adv_key_bytes == kp.hashed_adv_key_bytes
        assert dk.mac_address == kp.mac_address
        assert dk.ble_adv_payload() == bytes([0x1E, 0xFF]) + kp.adv_data()


def test_bucket_for_time() -> None:
    assert bucket_for_time(0, bucket_seconds=21600) == 0
    assert bucket_for_time(21599, bucket_seconds=21600) == 0
    assert bucket_for_time(21600, bucket_seconds=21600) == 1
    with pytest.raises(ValueError):
        bucket_for_time(100, bucket_seconds=0)


def test_secret_file_permissions_and_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PINGMY_SECRET", raising=False)
    secret = generate_secret()
    path = tmp_path / "cfg" / "secret"

    written = write_secret_file(path, secret)
    assert written == path
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert load_secret(path) == secret

    with pytest.raises(FileExistsError):
        write_secret_file(path, secret, force=False)

    # World-readable secret file must be rejected.
    os.chmod(path, 0o644)
    with pytest.raises(PermissionError):
        load_secret(path)

    # Existing parent directories must keep their permissions (e.g. /tmp or /etc).
    shared_dir = tmp_path / "shared"
    shared_dir.mkdir(mode=0o755)
    os.chmod(shared_dir, 0o755)
    write_secret_file(shared_dir / "secret", secret)
    assert stat.S_IMODE(shared_dir.stat().st_mode) == 0o755
    assert stat.S_IMODE((shared_dir / "secret").stat().st_mode) == 0o600

    # Env var takes precedence when path is omitted.
    monkeypatch.setenv("PINGMY_SECRET", base64.b64encode(secret).decode("ascii"))
    assert load_secret(None) == secret

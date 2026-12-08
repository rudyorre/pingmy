"""Pure-stdlib Linux raw Bluetooth HCI broadcaster for Apple Offline Finding frames."""

from __future__ import annotations

import errno
import fcntl
import logging
import socket
import struct
import time
from dataclasses import dataclass
from typing import Protocol

from pingmy.keys import DerivedKey

log = logging.getLogger(__name__)

# Bluetooth Core Spec HCI constants
HCI_COMMAND_PKT = 0x01
HCI_EVENT_PKT = 0x04

EVT_CMD_COMPLETE = 0x0E
EVT_CMD_STATUS = 0x0F

OGF_LE_CTL = 0x08
OCF_LE_SET_RANDOM_ADDRESS = 0x0005
OCF_LE_SET_ADVERTISING_PARAMETERS = 0x0006
OCF_LE_SET_ADVERTISING_DATA = 0x0008
OCF_LE_SET_ADVERTISING_ENABLE = 0x000A

HCI_ERR_COMMAND_DISALLOWED = 0x0C

# Linux kernel <net/bluetooth/hci.h>: _IOW('H', 201, int)
HCIDEVUP = 0x400448C9

# BLE spec interval bounds for ADV_NONCONN_IND in 0.625ms units (100ms .. 10.24s)
_MIN_INTERVAL_UNITS = 0x00A0
_MAX_INTERVAL_UNITS = 0x4000


class HCIError(RuntimeError):
    """Raised when a Bluetooth HCI operation fails."""


@dataclass(frozen=True, slots=True)
class HCICommand:
    """Single Bluetooth HCI command packet."""

    name: str
    ogf: int
    ocf: int
    params: bytes
    allow_disallowed: bool = False

    @property
    def opcode(self) -> int:
        return (self.ogf << 10) | self.ocf

    def to_packet(self) -> bytes:
        if len(self.params) > 255:
            raise ValueError(f"HCI params too long ({len(self.params)} > 255)")
        return struct.pack("<BHB", HCI_COMMAND_PKT, self.opcode, len(self.params)) + self.params


def interval_ms_to_units(interval_ms: int) -> int:
    """Convert milliseconds to Bluetooth 0.625ms advertising units (clamped to spec bounds)."""
    units = round(interval_ms / 0.625)
    return max(_MIN_INTERVAL_UNITS, min(_MAX_INTERVAL_UNITS, units))


def build_advertise_sequence(
    key: DerivedKey,
    *,
    interval_ms: int = 2000,
    status: int = 0x00,
    hint: int = 0x00,
) -> list[HCICommand]:
    """Build standard Bluetooth 4.0+ LE HCI commands to broadcast a Find My Offline Finding key.

    Uses standard `LE Set Random Address` + `Own_Address_Type=0x01` (works across Intel, Realtek,
    Broadcom, MediaTek, and USB adapters — unlike vendor-specific Broadcom BD_ADDR hacks).
    """
    units = interval_ms_to_units(interval_ms)
    # HCI expects the 6-byte Random Static MAC in little-endian wire order.
    mac_le = key.mac_bytes[::-1]
    adv_payload = key.ble_adv_payload(status=status, hint=hint)

    # LE Set Advertising Parameters (15 bytes):
    # min_int, max_int, ADV_NONCONN_IND (0x03), Own_Addr=Random (0x01),
    # Peer_Addr_Type=0x00, Peer_Addr=00*6, Channel_Map=0x07 (ch 37/38/39), Filter=0x00
    adv_params = struct.pack(
        "<HHBBB6sBB",
        units,
        units,
        0x03,
        0x01,
        0x00,
        b"\x00" * 6,
        0x07,
        0x00,
    )
    adv_data = bytes([len(adv_payload)]) + adv_payload.ljust(31, b"\x00")

    return [
        HCICommand(
            name="LE Set Advertising Enable (disable)",
            ogf=OGF_LE_CTL,
            ocf=OCF_LE_SET_ADVERTISING_ENABLE,
            params=b"\x00",
            allow_disallowed=True,
        ),
        HCICommand(
            name="LE Set Random Address",
            ogf=OGF_LE_CTL,
            ocf=OCF_LE_SET_RANDOM_ADDRESS,
            params=mac_le,
        ),
        HCICommand(
            name="LE Set Advertising Parameters",
            ogf=OGF_LE_CTL,
            ocf=OCF_LE_SET_ADVERTISING_PARAMETERS,
            params=adv_params,
        ),
        HCICommand(
            name="LE Set Advertising Data",
            ogf=OGF_LE_CTL,
            ocf=OCF_LE_SET_ADVERTISING_DATA,
            params=adv_data,
        ),
        HCICommand(
            name="LE Set Advertising Enable (enable)",
            ogf=OGF_LE_CTL,
            ocf=OCF_LE_SET_ADVERTISING_ENABLE,
            params=b"\x01",
        ),
    ]


def build_stop_command() -> HCICommand:
    """Build HCI command to stop BLE advertising."""
    return HCICommand(
        name="LE Set Advertising Enable (disable)",
        ogf=OGF_LE_CTL,
        ocf=OCF_LE_SET_ADVERTISING_ENABLE,
        params=b"\x00",
        allow_disallowed=True,
    )


class Broadcaster(Protocol):
    """Minimal broadcaster interface used by the agent and tests."""

    def start(self, key: DerivedKey) -> None: ...

    def stop(self) -> None: ...

    def close(self) -> None: ...


class _RawHCISocket(Protocol):
    """Subset of socket methods needed by HCIBroadcaster (enables mock testing)."""

    def send(self, data: bytes) -> int: ...

    def recv(self, bufsize: int) -> bytes: ...

    def setsockopt(self, level: int, optname: int, value: bytes) -> None: ...

    def settimeout(self, value: float | None) -> None: ...

    def close(self) -> None: ...


def _open_linux_hci_socket(dev_id: int) -> socket.socket:
    """Open, bring UP, and bind a Linux raw Bluetooth HCI socket."""
    if not hasattr(socket, "AF_BLUETOOTH") or not hasattr(socket, "BTPROTO_HCI"):
        raise HCIError("Python on this platform was not built with Linux AF_BLUETOOTH support.")

    try:
        sock = socket.socket(socket.AF_BLUETOOTH, socket.SOCK_RAW, socket.BTPROTO_HCI)
    except PermissionError as exc:
        raise HCIError(
            "Permission denied opening raw Bluetooth HCI socket. "
            "Run as root or grant CAP_NET_RAW + CAP_NET_ADMIN."
        ) from exc
    except OSError as exc:
        raise HCIError(f"Failed to create AF_BLUETOOTH socket: {exc}") from exc

    try:
        try:
            fcntl.ioctl(sock.fileno(), HCIDEVUP, dev_id)
        except OSError as exc:
            if exc.errno == errno.EALREADY:
                pass
            elif exc.errno in (errno.EPERM, errno.EACCES):
                raise HCIError(
                    f"Permission denied bringing up hci{dev_id}. "
                    "Run as root or grant CAP_NET_ADMIN."
                ) from exc
            elif exc.errno == errno.ENODEV:
                raise HCIError(
                    f"Bluetooth adapter hci{dev_id} not found (check `/sys/class/bluetooth`)."
                ) from exc
            elif exc.errno == errno.ERFKILL:
                raise HCIError(
                    f"Bluetooth adapter hci{dev_id} is rfkill-blocked (`rfkill unblock bluetooth`)."
                ) from exc
            else:
                raise HCIError(f"Failed to bring up hci{dev_id}: {exc}") from exc

        sock.bind((dev_id,))
        sock.settimeout(2.0)
        return sock
    except Exception:
        sock.close()
        raise


def _pack_hci_filter(opcode: int) -> bytes:
    """Pack Linux `struct hci_ufilter` (16 bytes) for Command Complete/Status events."""
    type_mask = 1 << HCI_EVENT_PKT
    event_mask_lo = (1 << EVT_CMD_COMPLETE) | (1 << EVT_CMD_STATUS)
    event_mask_hi = 0
    return struct.pack("<IIIH2x", type_mask, event_mask_lo, event_mask_hi, opcode)


class HCIBroadcaster:
    """Broadcasts Apple Offline Finding keys directly over a Linux Bluetooth HCI adapter."""

    def __init__(
        self,
        dev_id: int = 0,
        *,
        interval_ms: int = 2000,
        sock: _RawHCISocket | None = None,
        timeout: float = 2.0,
    ) -> None:
        self.dev_id = dev_id
        self.interval_ms = interval_ms
        self._timeout = timeout
        self._sock: _RawHCISocket | None = sock
        self._owns_sock = sock is None
        self.active_key: DerivedKey | None = None

    def _ensure_socket(self) -> _RawHCISocket:
        if self._sock is None:
            self._sock = _open_linux_hci_socket(self.dev_id)
        return self._sock

    def send_command(self, cmd: HCICommand) -> int:
        """Send one HCI command and wait for its Command Complete/Status code."""
        sock = self._ensure_socket()
        sol_hci = getattr(socket, "SOL_HCI", 0)
        hci_filter = getattr(socket, "HCI_FILTER", 2)
        sock.setsockopt(sol_hci, hci_filter, _pack_hci_filter(cmd.opcode))
        sock.settimeout(self._timeout)
        sock.send(cmd.to_packet())

        deadline = time.monotonic() + self._timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise HCIError(
                    f"Timed out waiting for HCI reply to {cmd.name} (0x{cmd.opcode:04x})"
                )
            sock.settimeout(remaining)
            try:
                pkt = sock.recv(260)
            except TimeoutError as exc:
                raise HCIError(
                    f"Timed out waiting for HCI reply to {cmd.name} (0x{cmd.opcode:04x})"
                ) from exc

            if len(pkt) < 6 or pkt[0] != HCI_EVENT_PKT:
                continue

            evt = pkt[1]
            if evt == EVT_CMD_COMPLETE and len(pkt) >= 7:
                reply_opcode = struct.unpack_from("<H", pkt, 4)[0]
                if reply_opcode == cmd.opcode:
                    status = pkt[6]
                    break
            elif evt == EVT_CMD_STATUS and len(pkt) >= 7:
                reply_opcode = struct.unpack_from("<H", pkt, 5)[0]
                if reply_opcode == cmd.opcode:
                    status = pkt[3]
                    break

        if status != 0x00 and not (cmd.allow_disallowed and status == HCI_ERR_COMMAND_DISALLOWED):
            raise HCIError(
                f"HCI command {cmd.name!r} (0x{cmd.opcode:04x}) failed with status 0x{status:02x}. "
                "If bluetoothd is running, stop it first (`systemctl stop bluetooth`)."
            )
        return status

    def start(self, key: DerivedKey) -> None:
        """Configure the Random Static MAC + Offline Finding payload and start BLE advertising."""
        for cmd in build_advertise_sequence(key, interval_ms=self.interval_ms):
            self.send_command(cmd)
        self.active_key = key
        log.info(
            "BLE advertising %s (bucket=%d mac=%s hci=%d)",
            key.code.name,
            key.bucket,
            key.mac_address,
            self.dev_id,
        )

    def stop(self) -> None:
        """Stop BLE advertising."""
        self.send_command(build_stop_command())
        if self.active_key is not None:
            log.info("Stopped BLE advertising (%s)", self.active_key.code.name)
        self.active_key = None

    def close(self) -> None:
        if self._sock is not None and self._owns_sock:
            try:
                self._sock.close()
            finally:
                self._sock = None

    def __enter__(self) -> HCIBroadcaster:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


class DryRunBroadcaster:
    """Logs BLE transitions without touching Bluetooth hardware."""

    def __init__(self, *, interval_ms: int = 2000) -> None:
        self.interval_ms = interval_ms
        self.active_key: DerivedKey | None = None

    def start(self, key: DerivedKey) -> None:
        self.active_key = key
        log.info(
            "[dry-run] START BLE %s (bucket=%d mac=%s adv=%s)",
            key.code.name,
            key.bucket,
            key.mac_address,
            key.ble_adv_payload().hex(),
        )

    def stop(self) -> None:
        if self.active_key is not None:
            log.info("[dry-run] STOP BLE (%s)", self.active_key.code.name)
        self.active_key = None

    def close(self) -> None:
        pass

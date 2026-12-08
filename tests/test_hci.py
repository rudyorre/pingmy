"""Tests for raw Bluetooth HCI command packing and HCIBroadcaster protocol handling."""

from __future__ import annotations

import struct

import pytest

from pingmy.codes import StatusCode
from pingmy.hci import (
    EVT_CMD_COMPLETE,
    HCI_COMMAND_PKT,
    HCI_ERR_COMMAND_DISALLOWED,
    HCI_EVENT_PKT,
    HCIBroadcaster,
    HCIError,
    build_advertise_sequence,
    interval_ms_to_units,
)
from pingmy.keys import derive_key


def _cmd_complete(opcode: int, status: int = 0x00) -> bytes:
    return struct.pack("<BBBBHB", HCI_EVENT_PKT, EVT_CMD_COMPLETE, 4, 1, opcode, status)


class FakeHCISocket:
    def __init__(self, replies: list[bytes]) -> None:
        self._replies = list(replies)
        self.sent: list[bytes] = []
        self.closed = False

    def send(self, data: bytes) -> int:
        self.sent.append(data)
        return len(data)

    def recv(self, bufsize: int) -> bytes:
        assert self._replies, "Unexpected recv with no queued replies"
        return self._replies.pop(0)

    def setsockopt(self, level: int, optname: int, value: bytes) -> None:
        assert len(value) == 16  # Linux struct hci_ufilter

    def settimeout(self, value: float | None) -> None:
        pass

    def close(self) -> None:
        self.closed = True


def test_interval_ms_to_units() -> None:
    assert interval_ms_to_units(2000) == 3200  # 0x0C80
    assert interval_ms_to_units(10) == 0x00A0  # clamped to 100ms min
    assert interval_ms_to_units(99_999) == 0x4000  # clamped to 10.24s max


def test_build_advertise_sequence_wire_format() -> None:
    dk = derive_key(b"\x11" * 32, 42, StatusCode.TEST_PING)
    cmds = build_advertise_sequence(dk, interval_ms=2000)
    assert [c.opcode for c in cmds] == [0x200A, 0x2005, 0x2006, 0x2008, 0x200A]

    # 1. Disable advertising
    assert cmds[0].to_packet() == struct.pack("<BHBB", HCI_COMMAND_PKT, 0x200A, 1, 0)

    # 2. Random Static MAC in little-endian wire order
    assert cmds[1].params == dk.mac_bytes[::-1]
    assert cmds[1].params[-1] & 0xC0 == 0xC0

    # 3. Advertising parameters: 2000ms (0x0C80), ADV_NONCONN_IND (3), Own_Addr=Random (1)
    min_i, max_i, adv_type, own_addr, peer_type, peer, ch_map, flt = struct.unpack(
        "<HHBBB6sBB", cmds[2].params
    )
    assert (min_i, max_i) == (3200, 3200)
    assert adv_type == 0x03
    assert own_addr == 0x01
    assert ch_map == 0x07

    # 4. Advertising data: 1 length byte (31) + 31-byte Apple Offline Finding payload
    assert len(cmds[3].params) == 32
    assert cmds[3].params[0] == 31
    assert cmds[3].params[1:] == dk.ble_adv_payload()

    # 5. Enable advertising
    assert cmds[4].params == b"\x01"


def test_hci_broadcaster_start_stop_and_error_handling() -> None:
    dk = derive_key(b"\x22" * 32, 7, StatusCode.ISP_DOWN)
    replies = [
        # Unrelated noise packet before initial Command Complete (disallowed is OK on stop)
        b"\x04\x3e\x02\x01\x00",
        _cmd_complete(0x200A, HCI_ERR_COMMAND_DISALLOWED),
        _cmd_complete(0x2005, 0x00),
        _cmd_complete(0x2006, 0x00),
        _cmd_complete(0x2008, 0x00),
        _cmd_complete(0x200A, 0x00),
        # Final stop()
        _cmd_complete(0x200A, 0x00),
    ]
    sock = FakeHCISocket(replies)
    bc = HCIBroadcaster(sock=sock)
    bc.start(dk)
    assert bc.active_key == dk
    assert len(sock.sent) == 5

    bc.stop()
    assert bc.active_key is None
    assert len(sock.sent) == 6

    # Controller failure on enable must raise HCIError
    bad_sock = FakeHCISocket(
        [
            _cmd_complete(0x200A, 0x00),
            _cmd_complete(0x2005, 0x00),
            _cmd_complete(0x2006, 0x00),
            _cmd_complete(0x2008, 0x00),
            _cmd_complete(0x200A, 0x0C),  # Disallowed on ENABLE is a real error
        ]
    )
    with pytest.raises(HCIError, match="0x0c"):
        HCIBroadcaster(sock=bad_sock).start(dk)

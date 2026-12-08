"""Outage and self-test status codes encoded as Find My keys."""

from __future__ import annotations

from enum import IntEnum


class StatusCode(IntEnum):
    """One-byte status codebook shared between the home broadcaster and external watcher."""

    ISP_DOWN = 0x01
    ROUTER_DOWN = 0x02
    TAILSCALE_DOWN = 0x03
    VM_DOWN = 0x04
    TEST_PING = 0xFE

    @property
    def summary(self) -> str:
        return _SUMMARIES[self]


_SUMMARIES: dict[StatusCode, str] = {
    StatusCode.ISP_DOWN: "Server alive; home ISP/WAN unreachable",
    StatusCode.ROUTER_DOWN: "Server alive; local router/gateway unreachable",
    StatusCode.TAILSCALE_DOWN: "Server & WAN alive; Tailscale disconnected",
    StatusCode.VM_DOWN: "Physical host alive; target VM unreachable",
    StatusCode.TEST_PING: "Manual or scheduled end-to-end BLE self-test",
}


def parse_code(raw: str) -> StatusCode:
    """Parse a status code by name (case-insensitive) or integer/hex value."""
    text = raw.strip()
    upper = text.upper().replace("-", "_")
    if upper in StatusCode.__members__:
        return StatusCode[upper]
    try:
        value = int(text, 0)
    except ValueError as exc:
        valid = ", ".join(c.name for c in StatusCode)
        raise ValueError(f"Unknown status code {raw!r}; expected one of: {valid}") from exc
    try:
        return StatusCode(value)
    except ValueError as exc:
        valid = ", ".join(f"{c.name} (0x{c.value:02x})" for c in StatusCode)
        raise ValueError(f"Unknown status code 0x{value:02x}; expected one of: {valid}") from exc

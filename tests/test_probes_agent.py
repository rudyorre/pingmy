"""Tests for local connectivity probes and the home-server AgentStateMachine."""

from __future__ import annotations

from pathlib import Path

import pytest

from pingmy.agent import AgentStateMachine
from pingmy.codes import StatusCode
from pingmy.keys import DerivedKey
from pingmy.probes import (
    ProbeConfig,
    detect_default_gateway,
    evaluate_probes,
    parse_host_port,
)


class RecordingBroadcaster:
    def __init__(self) -> None:
        self.events: list[tuple[str, StatusCode | None, int | None]] = []

    def start(self, key: DerivedKey) -> None:
        self.events.append(("start", key.code, key.bucket))

    def stop(self) -> None:
        self.events.append(("stop", None, None))

    def close(self) -> None:
        self.events.append(("close", None, None))


def test_detect_default_gateway_parses_proc_net_route(tmp_path: Path) -> None:
    route_file = tmp_path / "route"
    route_file.write_text(
        "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
        "eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"
        "eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n",
        encoding="ascii",
    )
    assert detect_default_gateway(route_file) == "192.168.1.1"


def test_parse_host_port() -> None:
    assert parse_host_port("1.1.1.1:443") == ("1.1.1.1", 443)
    assert parse_host_port("192.168.122.10", default_port=22) == ("192.168.122.10", 22)
    assert parse_host_port("[::1]:2222") == ("::1", 2222)
    with pytest.raises(ValueError):
        parse_host_port("1.1.1.1:99999")


def test_evaluate_probes_precedence(monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = ProbeConfig(
        router="192.168.1.1",
        check_tailscale=True,
        vm_target=("192.168.122.10", 22),
    )

    # WAN down + router down -> ROUTER_DOWN
    monkeypatch.setattr("pingmy.probes.probe_tcp", lambda h, p, timeout=3.0: False)
    monkeypatch.setattr("pingmy.probes.probe_ping", lambda h, timeout=2.0: False)
    assert evaluate_probes(cfg) == StatusCode.ROUTER_DOWN

    # WAN down + router up -> ISP_DOWN
    monkeypatch.setattr("pingmy.probes.probe_ping", lambda h, timeout=2.0: True)
    assert evaluate_probes(cfg) == StatusCode.ISP_DOWN

    # WAN up + Tailscale down -> TAILSCALE_DOWN
    monkeypatch.setattr("pingmy.probes.probe_tcp", lambda h, p, timeout=3.0: h != "192.168.122.10")
    monkeypatch.setattr("pingmy.probes.probe_tailscale", lambda timeout=3.0: False)
    assert evaluate_probes(cfg) == StatusCode.TAILSCALE_DOWN

    # WAN up + Tailscale up + VM down -> VM_DOWN
    monkeypatch.setattr("pingmy.probes.probe_tailscale", lambda timeout=3.0: True)
    assert evaluate_probes(cfg) == StatusCode.VM_DOWN

    # Everything healthy -> None
    monkeypatch.setattr("pingmy.probes.probe_tcp", lambda h, p, timeout=3.0: True)
    assert evaluate_probes(cfg) is None


def test_agent_state_machine_debounce_rotation_and_recovery() -> None:
    now = [21_600.0 * 10]  # bucket 10
    bc = RecordingBroadcaster()
    sm = AgentStateMachine(
        b"\x33" * 32,
        bc,
        fail_threshold=3,
        bucket_seconds=21_600,
        clock=lambda: now[0],
    )

    # Healthy ticks stay completely silent.
    assert sm.step(None) is None
    assert bc.events == []

    # 2 failures don't trigger yet (debounced).
    assert sm.step(StatusCode.ISP_DOWN) is None
    assert sm.step(StatusCode.ISP_DOWN) is None
    assert bc.events == []

    # 3rd failure triggers BLE broadcast on bucket 10.
    active = sm.step(StatusCode.ISP_DOWN)
    assert active is not None and active.code == StatusCode.ISP_DOWN and active.bucket == 10
    assert bc.events == [("start", StatusCode.ISP_DOWN, 10)]

    # Repeated same failure in same bucket does NOT re-program HCI.
    sm.step(StatusCode.ISP_DOWN)
    assert len(bc.events) == 1

    # Bucket rollover mid-outage refreshes the key automatically.
    now[0] += 21_600.0  # bucket 11
    active = sm.step(StatusCode.ISP_DOWN)
    assert active is not None and active.bucket == 11
    assert bc.events[-1] == ("start", StatusCode.ISP_DOWN, 11)

    # Escalation to ROUTER_DOWN swaps advertised key immediately.
    active = sm.step(StatusCode.ROUTER_DOWN)
    assert active is not None and active.code == StatusCode.ROUTER_DOWN
    assert bc.events[-1] == ("start", StatusCode.ROUTER_DOWN, 11)

    # Recovery silences BLE immediately and resets debounce counter.
    assert sm.step(None) is None
    assert bc.events[-1] == ("stop", None, None)
    assert sm.step(StatusCode.ISP_DOWN) is None
    assert len(bc.events) == 4

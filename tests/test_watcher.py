"""Tests for Find My sighting filtering, WatchStateMachine, and CLI smoke flow."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from pingmy.cli import main
from pingmy.codes import StatusCode
from pingmy.watcher import (
    Sighting,
    WatchStateMachine,
    filter_sightings,
    haversine_meters,
    parse_home_fence,
)


def test_home_fence_and_sighting_filtering() -> None:
    home = parse_home_fence("37.7749,-122.4194,500")
    assert haversine_meters(37.7749, -122.4194, 37.7749, -122.4194) == pytest.approx(0.0)

    t0 = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
    t1 = datetime(2026, 12, 8, 12, 10, tzinfo=timezone.utc)
    t2 = datetime(2026, 12, 8, 12, 20, tzinfo=timezone.utc)

    raw = [
        # Too old
        Sighting(StatusCode.ISP_DOWN, 1, t0, 37.7749, -122.4194),
        # Outside home fence (~5 km away)
        Sighting(StatusCode.ROUTER_DOWN, 1, t2, 37.82, -122.4194),
        # Valid sighting near home
        Sighting(StatusCode.ISP_DOWN, 1, t1, 37.7750, -122.4194),
    ]
    kept = filter_sightings(raw, since=datetime(2026, 12, 8, 12, 5, tzinfo=timezone.utc), home=home)
    assert len(kept) == 1
    assert kept[0].code == StatusCode.ISP_DOWN
    assert kept[0].distance_m is not None and kept[0].distance_m < 25.0


def test_watch_state_machine_two_stage_and_silence_escalation() -> None:
    now = [1_700_000_000.0]
    queries: list[datetime] = []
    alerts: list[tuple[str, str, str]] = []
    next_sightings: list[Sighting] = []

    def query_fn(since: datetime) -> list[Sighting]:
        queries.append(since)
        return list(next_sightings)

    sm = WatchStateMachine(
        query_fn=query_fn,
        notify_fn=lambda title, body, prio: alerts.append((title, body, prio)),
        grace_seconds=900,
        findmy_interval=1200,
        silence_timeout=3600,
        clock=lambda: now[0],
    )

    # Healthy -> 0 Find My queries.
    assert sm.step(True) == "HEALTHY"
    assert queries == []

    # Target drops -> grace period, still 0 Find My queries.
    assert sm.step(False) == "GRACE"
    now[0] += 600
    assert sm.step(False) == "GRACE"
    assert queries == []

    # After 15m grace -> first Find My poll (empty so far).
    now[0] += 300
    assert sm.step(False) == "OUTAGE_NO_SIGHTING_YET"
    assert len(queries) == 1
    assert alerts == []

    # Before findmy_interval elapses -> does NOT hammer Apple API.
    now[0] += 600
    assert sm.step(False) == "OUTAGE_WAITING"
    assert len(queries) == 1

    # Next Find My poll finds ISP_DOWN -> single high-priority alert.
    now[0] += 600  # elapsed = 35m
    next_sightings.append(
        Sighting(
            StatusCode.ISP_DOWN,
            10,
            datetime.fromtimestamp(now[0] - 120, tz=timezone.utc),
            37.7749,
            -122.4194,
        )
    )
    assert sm.step(False) == "ISP_DOWN"
    assert len(queries) == 2
    assert len(alerts) == 1 and alerts[0][0] == "pingmy: ISP_DOWN"

    # Same status on next poll -> deduped (no duplicate alert).
    now[0] += 1200
    assert sm.step(False) == "ISP_DOWN"
    assert len(alerts) == 1

    # Recovery -> single RECOVERED notice, returns to 0-poll mode.
    now[0] += 60
    assert sm.step(True) == "HEALTHY"
    assert len(alerts) == 2 and alerts[1][0] == "pingmy: RECOVERED"

    # Second outage with TOTAL silence -> escalates to POWER OUTAGE OR CRASH at 60m.
    next_sightings.clear()
    now[0] += 60
    assert sm.step(False) == "GRACE"
    now[0] += 3600
    assert sm.step(False) == "SILENCE_POWER_OR_CRASH"
    assert alerts[-1][0] == "pingmy: POWER OUTAGE OR CRASH"
    assert alerts[-1][2] == "urgent"


def test_cli_init_keys_and_advertise_dry_run(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    secret_path = tmp_path / "secret"
    assert main(["init", "--secret", str(secret_path)]) == 0
    capsys.readouterr()

    assert main(["keys", "--secret", str(secret_path), "--bucket", "500", "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert len(rows) == len(StatusCode)
    assert {r["code"] for r in rows} == {c.name for c in StatusCode}

    assert (
        main(
            ["advertise", "TEST_PING", "--secret", str(secret_path), "--bucket", "500", "--dry-run"]
        )
        == 0
    )
    out = capsys.readouterr().out
    assert "0x2005  LE Set Random Address" in out
    assert "0x2008  LE Set Advertising Data" in out

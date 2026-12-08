"""External Find My watcher: Apple ID login, one-shot `check`, and two-stage `watch`."""

from __future__ import annotations

import getpass
import logging
import math
import os
import signal
import stat
import time
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pingmy.codes import StatusCode
from pingmy.keys import (
    DEFAULT_ACCOUNT_PATH,
    DEFAULT_BUCKET_SECONDS,
    DerivedKey,
    bucket_for_time,
    derive_codebook,
)
from pingmy.probes import parse_host_port, probe_tcp

log = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class HomeFence:
    """Optional apartment coordinate fence to verify Find My sightings came from home."""

    latitude: float
    longitude: float
    radius_m: float = 500.0


@dataclass(frozen=True, slots=True)
class Sighting:
    """A decoded Find My status sighting."""

    code: StatusCode
    bucket: int
    timestamp: datetime  # UTC
    latitude: float | None = None
    longitude: float | None = None
    horizontal_accuracy: int | None = None
    confidence: int | None = None
    distance_m: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code.name,
            "code_hex": f"0x{self.code.value:02x}",
            "summary": self.code.summary,
            "bucket": self.bucket,
            "timestamp": self.timestamp.isoformat(),
            "latitude": self.latitude,
            "longitude": self.longitude,
            "horizontal_accuracy_m": self.horizontal_accuracy,
            "confidence": self.confidence,
            "distance_m": round(self.distance_m, 1) if self.distance_m is not None else None,
        }


def parse_home_fence(spec: str) -> HomeFence:
    """Parse `LAT,LON[,RADIUS_M]` into a HomeFence."""
    parts = [p.strip() for p in spec.split(",")]
    if len(parts) not in (2, 3):
        raise ValueError("Home fence must be `LAT,LON` or `LAT,LON,RADIUS_M`")
    lat = float(parts[0])
    lon = float(parts[1])
    radius = float(parts[2]) if len(parts) == 3 else 500.0
    if not (-90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0):
        raise ValueError(f"Coordinates out of range: {lat}, {lon}")
    if radius <= 0:
        raise ValueError("Radius must be positive")
    return HomeFence(latitude=lat, longitude=lon, radius_m=radius)


def haversine_meters(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Great-circle distance in meters between two WGS84 points."""
    earth_r = 6_371_000.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * earth_r * math.atan2(math.sqrt(a), math.sqrt(1 - a))


def filter_sightings(
    sightings: list[Sighting],
    *,
    since: datetime | None = None,
    home: HomeFence | None = None,
) -> list[Sighting]:
    """Filter sightings by minimum UTC timestamp and optional home geofence, newest first."""
    kept: list[Sighting] = []
    for s in sightings:
        ts = s.timestamp.astimezone(timezone.utc)
        if since is not None and ts < since.astimezone(timezone.utc):
            continue
        dist: float | None = s.distance_m
        if home is not None and s.latitude is not None and s.longitude is not None:
            dist = haversine_meters(home.latitude, home.longitude, s.latitude, s.longitude)
            if dist > home.radius_m:
                continue
        kept.append(
            Sighting(
                code=s.code,
                bucket=s.bucket,
                timestamp=ts,
                latitude=s.latitude,
                longitude=s.longitude,
                horizontal_accuracy=s.horizontal_accuracy,
                confidence=s.confidence,
                distance_m=dist,
            )
        )
    kept.sort(key=lambda item: item.timestamp, reverse=True)
    return kept


def _require_findmy() -> Any:
    try:
        import findmy
    except ImportError as exc:
        raise RuntimeError(
            "The optional `findmy` dependency is required for login/check/watch.\n"
            "Install it with: uv pip install 'pingmy[watch]' (or `uv run --extra watch pingmy`)."
        ) from exc
    return findmy


def _save_account_0600(account: Any, path: Path) -> None:
    path = path.expanduser()
    if not path.parent.exists():
        path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.close(fd)
    account.to_json(tmp)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def _load_account(account_path: Path, *, libs_path: Path | None = None) -> Any:
    findmy = _require_findmy()
    path = account_path.expanduser()
    if not path.exists():
        raise FileNotFoundError(
            f"Apple account state not found at {path}. Run `pingmy login` first."
        )
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode & 0o077:
        raise PermissionError(
            f"Refusing to read world/group-accessible account file {path} "
            f"(mode {oct(mode)}; run `chmod 600 {path}`)"
        )
    anisette_libs = libs_path or (path.parent / "ani_libs.bin")
    return findmy.AppleAccount.from_json(path, anisette_libs_path=anisette_libs)


def login_interactive(
    account_path: Path = DEFAULT_ACCOUNT_PATH,
    *,
    anisette_url: str | None = None,
    email: str | None = None,
) -> Path:
    """Interactively authenticate a dedicated burner Apple ID and save 0600 session state."""
    findmy = _require_findmy()
    path = account_path.expanduser()
    if not path.parent.exists():
        path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)

    if anisette_url:
        anisette = findmy.RemoteAnisetteProvider(anisette_url)
    else:
        anisette = findmy.LocalAnisetteProvider(libs_path=path.parent / "ani_libs.bin")

    account = findmy.AppleAccount(anisette)
    user = email or input("Burner Apple ID email: ").strip()
    password = getpass.getpass("Password: ")

    state = account.login(user, password)
    if state == findmy.LoginState.REQUIRE_2FA:
        methods = list(account.get_2fa_methods())
        if not methods:
            raise RuntimeError("Apple requested 2FA, but no 2FA methods were returned.")
        for idx, method in enumerate(methods):
            if isinstance(method, findmy.SyncTrustedDeviceSecondFactor):
                label = "Trusted Apple device"
            elif isinstance(method, findmy.SyncSmsSecondFactor):
                label = f"SMS ({method.phone_number})"
            else:
                label = repr(method)
            print(f"  [{idx}] {label}")
        choice = 0 if len(methods) == 1 else int(input("Select 2FA method index: ").strip())
        chosen = methods[choice]
        chosen.request()
        code = input("Enter 6-digit 2FA code: ").strip()
        state = chosen.submit(code)

    if state != findmy.LoginState.LOGGED_IN:
        raise RuntimeError(f"Apple login did not complete (final state: {state})")

    _save_account_0600(account, path)
    return path


def query_findmy(
    secret: bytes,
    *,
    account_path: Path = DEFAULT_ACCOUNT_PATH,
    buckets: int = 2,
    bucket_seconds: int = DEFAULT_BUCKET_SECONDS,
    codes: list[StatusCode] | None = None,
    since: datetime | None = None,
    home: HomeFence | None = None,
    now: float | None = None,
) -> list[Sighting]:
    """Query Apple Find My in one batched request for candidate status keys."""
    if buckets < 1:
        raise ValueError("buckets must be >= 1")
    findmy = _require_findmy()
    account = _load_account(account_path)

    current_bucket = bucket_for_time(now, bucket_seconds=bucket_seconds)
    derived_by_kp: dict[Any, DerivedKey] = {}
    keypairs: list[Any] = []
    for offset in range(buckets):
        b = current_bucket - offset
        if b < 0:
            break
        for dk in derive_codebook(secret, b, codes=codes):
            kp = findmy.KeyPair(dk.private_key_bytes, name=f"{dk.code.name}@{dk.bucket}")
            derived_by_kp[kp] = dk
            keypairs.append(kp)

    if len(keypairs) > 256:
        raise ValueError(f"Too many candidate keys ({len(keypairs)} > 256 per Apple API request)")

    raw_reports = account.fetch_location_history(keypairs)
    # Persist refreshed Apple auth tokens if the session rotated during the fetch.
    _save_account_0600(account, account_path)

    sightings: list[Sighting] = []
    for kp, reports in raw_reports.items():
        dk = derived_by_kp[kp]
        for rep in reports:
            if not rep.is_decrypted and rep.can_decrypt(kp):
                rep.decrypt(kp)
            ts = rep.timestamp.astimezone(timezone.utc)
            lat = rep.latitude if rep.is_decrypted else None
            lon = rep.longitude if rep.is_decrypted else None
            acc = rep.horizontal_accuracy if rep.is_decrypted else None
            sightings.append(
                Sighting(
                    code=dk.code,
                    bucket=dk.bucket,
                    timestamp=ts,
                    latitude=lat,
                    longitude=lon,
                    horizontal_accuracy=acc,
                    confidence=rep.confidence,
                )
            )

    return filter_sightings(sightings, since=since, home=home)


def send_ntfy(url: str, title: str, message: str, *, priority: str = "default") -> bool:
    """Send a push notification via ntfy-compatible HTTP POST."""
    req = urllib.request.Request(
        url,
        data=message.encode("utf-8"),
        method="POST",
        headers={
            "Title": title,
            "Priority": priority,
            "User-Agent": "pingmy/0.1",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=10.0) as resp:
            return 200 <= resp.status < 400
    except OSError as exc:
        log.error("Notification POST failed (%s): %s", url, exc)
        return False


def probe_external_target(target: str, *, timeout: float = 5.0) -> bool:
    """Probe an external home-server target via HTTP(S) URL or `tcp://host:port`."""
    if target.startswith(("http://", "https://")):
        req = urllib.request.Request(target, headers={"User-Agent": "pingmy-watch/0.1"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return 200 <= resp.status < 500
        except OSError:
            return False
    spec = target.removeprefix("tcp://")
    host, port = parse_host_port(spec, default_port=443)
    return probe_tcp(host, port, timeout=timeout)


class WatchStateMachine:
    """Two-stage outage watcher: 0 Find My calls while healthy, event-driven fallback on outage."""

    def __init__(
        self,
        *,
        query_fn: Callable[[datetime], list[Sighting]],
        notify_fn: Callable[[str, str, str], None],
        grace_seconds: float = 15 * 60,
        findmy_interval: float = 20 * 60,
        silence_timeout: float = 60 * 60,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._query_fn = query_fn
        self._notify_fn = notify_fn
        self._grace_seconds = grace_seconds
        self._findmy_interval = findmy_interval
        self._silence_timeout = silence_timeout
        self._clock = clock

        self.outage_started_at: float | None = None
        self.last_findmy_poll: float | None = None
        self.last_alerted_state: str | None = None
        self.seen_code_this_outage: StatusCode | None = None

    def step(self, target_alive: bool) -> str:
        """Process one target liveness result and return the current watch state label."""
        now = self._clock()
        if target_alive:
            if self.last_alerted_state is not None:
                duration_m = (
                    int((now - self.outage_started_at) // 60)
                    if self.outage_started_at is not None
                    else 0
                )
                self._notify_fn(
                    "pingmy: RECOVERED",
                    f"Home server target is reachable again (outage ~{duration_m}m).",
                    "default",
                )
            self.outage_started_at = None
            self.last_findmy_poll = None
            self.last_alerted_state = None
            self.seen_code_this_outage = None
            return "HEALTHY"

        if self.outage_started_at is None:
            self.outage_started_at = now
            log.warning("Target unreachable; waiting %.0fs grace period", self._grace_seconds)
            return "GRACE"

        elapsed = now - self.outage_started_at
        if elapsed < self._grace_seconds:
            return "GRACE"

        due_for_poll = (
            self.last_findmy_poll is None or (now - self.last_findmy_poll) >= self._findmy_interval
        )
        if not due_for_poll:
            return self.last_alerted_state or "OUTAGE_WAITING"

        self.last_findmy_poll = now
        since_dt = datetime.fromtimestamp(self.outage_started_at - 300.0, tz=timezone.utc)
        sightings = self._query_fn(since_dt)

        if sightings:
            latest = sightings[0]
            self.seen_code_this_outage = latest.code
            if self.last_alerted_state != latest.code.name:
                age_m = max(0, int((now - latest.timestamp.timestamp()) // 60))
                loc = (
                    f" ({latest.latitude:.4f}, {latest.longitude:.4f})"
                    if latest.latitude is not None and latest.longitude is not None
                    else ""
                )
                self._notify_fn(
                    f"pingmy: {latest.code.name}",
                    f"{latest.code.summary}. Last Find My sighting {age_m}m ago{loc}.",
                    "high",
                )
                self.last_alerted_state = latest.code.name
            return latest.code.name

        if elapsed >= self._silence_timeout and self.seen_code_this_outage is None:
            if self.last_alerted_state != "SILENCE_POWER_OR_CRASH":
                mins = int(elapsed // 60)
                self._notify_fn(
                    "pingmy: POWER OUTAGE OR CRASH",
                    f"Target unreachable for {mins}m and no Find My distress key was sighted. "
                    "Likely power cut or physical host lockup.",
                    "urgent",
                )
                self.last_alerted_state = "SILENCE_POWER_OR_CRASH"
            return "SILENCE_POWER_OR_CRASH"

        return "OUTAGE_NO_SIGHTING_YET"


def run_watch(
    secret: bytes,
    *,
    target: str,
    account_path: Path = DEFAULT_ACCOUNT_PATH,
    probe_interval: float = 60.0,
    grace_seconds: float = 15 * 60,
    findmy_interval: float = 20 * 60,
    silence_timeout: float = 60 * 60,
    buckets: int = 2,
    bucket_seconds: int = DEFAULT_BUCKET_SECONDS,
    home: HomeFence | None = None,
    ntfy_url: str | None = None,
) -> None:
    """Run the two-stage external watcher loop until SIGINT/SIGTERM."""
    _require_findmy()

    def _query(since_dt: datetime) -> list[Sighting]:
        try:
            return query_findmy(
                secret,
                account_path=account_path,
                buckets=buckets,
                bucket_seconds=bucket_seconds,
                since=since_dt,
                home=home,
            )
        except Exception as exc:
            log.error("Find My query failed: %s", exc)
            return []

    def _notify(title: str, body: str, priority: str) -> None:
        log.warning("%s — %s", title, body)
        if ntfy_url:
            send_ntfy(ntfy_url, title, body, priority=priority)

    sm = WatchStateMachine(
        query_fn=_query,
        notify_fn=_notify,
        grace_seconds=grace_seconds,
        findmy_interval=findmy_interval,
        silence_timeout=silence_timeout,
    )
    stopping = False

    def _handle_signal(signum: int, _frame: object) -> None:
        nonlocal stopping
        log.info("Received signal %d; shutting down watcher", signum)
        stopping = True

    prev_int = signal.signal(signal.SIGINT, _handle_signal)
    prev_term = signal.signal(signal.SIGTERM, _handle_signal)

    log.info(
        "pingmy watch started (target=%s interval=%.0fs grace=%.0fs findmy=%.0fs silence=%.0fs)",
        target,
        probe_interval,
        grace_seconds,
        findmy_interval,
        silence_timeout,
    )
    try:
        while not stopping:
            alive = probe_external_target(target)
            state = sm.step(alive)
            log.debug("watch tick: alive=%s state=%s", alive, state)

            deadline = time.monotonic() + probe_interval
            while not stopping and time.monotonic() < deadline:
                time.sleep(min(1.0, max(0.0, deadline - time.monotonic())))
    finally:
        signal.signal(signal.SIGINT, prev_int)
        signal.signal(signal.SIGTERM, prev_term)

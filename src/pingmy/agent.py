"""Home-server outage monitor daemon that activates BLE broadcasting only on failure."""

from __future__ import annotations

import logging
import signal
import time
from collections.abc import Callable

from pingmy.codes import StatusCode
from pingmy.hci import Broadcaster
from pingmy.keys import DEFAULT_BUCKET_SECONDS, DerivedKey, bucket_for_time, derive_key
from pingmy.probes import ProbeConfig, evaluate_probes, send_heartbeat

log = logging.getLogger(__name__)


class AgentStateMachine:
    """Debounces probe failures and manages BLE key broadcasting + bucket rotation."""

    def __init__(
        self,
        secret: bytes,
        broadcaster: Broadcaster,
        *,
        fail_threshold: int = 3,
        bucket_seconds: int = DEFAULT_BUCKET_SECONDS,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if fail_threshold < 1:
            raise ValueError("fail_threshold must be >= 1")
        self._secret = secret
        self._broadcaster = broadcaster
        self._fail_threshold = fail_threshold
        self._bucket_seconds = bucket_seconds
        self._clock = clock

        self.consecutive_failures: int = 0
        self.pending_code: StatusCode | None = None
        self.active_key: DerivedKey | None = None

    def step(self, detected: StatusCode | None) -> DerivedKey | None:
        """Process one probe result; returns the actively advertised key (or None when silent)."""
        if detected is None:
            if self.consecutive_failures > 0:
                log.info("Connectivity recovered (was %s)", self.pending_code)
            self.consecutive_failures = 0
            self.pending_code = None
            if self.active_key is not None:
                self._broadcaster.stop()
                self.active_key = None
            return None

        self.consecutive_failures += 1
        self.pending_code = detected

        if self.consecutive_failures < self._fail_threshold:
            log.warning(
                "Probe failed: %s (%d/%d before BLE broadcast)",
                detected.name,
                self.consecutive_failures,
                self._fail_threshold,
            )
            return self.active_key

        bucket = bucket_for_time(self._clock(), bucket_seconds=self._bucket_seconds)
        if (
            self.active_key is None
            or self.active_key.code != detected
            or self.active_key.bucket != bucket
        ):
            key = derive_key(self._secret, bucket, detected)
            self._broadcaster.start(key)
            self.active_key = key

        return self.active_key

    def shutdown(self) -> None:
        """Stop advertising cleanly on exit."""
        if self.active_key is not None:
            try:
                self._broadcaster.stop()
            finally:
                self.active_key = None


def run_agent(
    secret: bytes,
    broadcaster: Broadcaster,
    probe_cfg: ProbeConfig,
    *,
    probe_interval: float = 60.0,
    fail_threshold: int = 3,
    bucket_seconds: int = DEFAULT_BUCKET_SECONDS,
) -> None:
    """Run the home-server agent loop until SIGINT/SIGTERM."""
    sm = AgentStateMachine(
        secret,
        broadcaster,
        fail_threshold=fail_threshold,
        bucket_seconds=bucket_seconds,
    )
    stopping = False

    def _handle_signal(signum: int, _frame: object) -> None:
        nonlocal stopping
        log.info("Received signal %d; shutting down", signum)
        stopping = True

    prev_int = signal.signal(signal.SIGINT, _handle_signal)
    prev_term = signal.signal(signal.SIGTERM, _handle_signal)

    log.info(
        "pingmy agent started (interval=%.0fs threshold=%d bucket=%ds)",
        probe_interval,
        fail_threshold,
        bucket_seconds,
    )
    try:
        while not stopping:
            detected = evaluate_probes(probe_cfg)
            active = sm.step(detected)
            if detected is None and active is None and probe_cfg.heartbeat_url:
                send_heartbeat(probe_cfg.heartbeat_url, timeout=probe_cfg.timeout)

            # Sleep in 1s chunks so SIGTERM exits promptly.
            deadline = time.monotonic() + probe_interval
            while not stopping and time.monotonic() < deadline:
                time.sleep(min(1.0, max(0.0, deadline - time.monotonic())))
    finally:
        sm.shutdown()
        broadcaster.close()
        signal.signal(signal.SIGINT, prev_int)
        signal.signal(signal.SIGTERM, prev_term)

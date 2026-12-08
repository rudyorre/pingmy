"""Local connectivity and service probes for the home-server agent."""

from __future__ import annotations

import json
import logging
import socket
import struct
import subprocess
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from pingmy.codes import StatusCode

log = logging.getLogger(__name__)

DEFAULT_WAN_TARGETS: tuple[tuple[str, int], ...] = (
    ("1.1.1.1", 443),
    ("8.8.8.8", 443),
)


@dataclass(frozen=True, slots=True)
class ProbeConfig:
    """Connectivity probes executed by `pingmy agent` on each tick."""

    router: str | None = None  # None => auto-detect default gateway from /proc/net/route
    wan_targets: tuple[tuple[str, int], ...] = DEFAULT_WAN_TARGETS
    check_tailscale: bool = False
    vm_target: tuple[str, int] | None = None  # e.g. ("192.168.122.10", 22)
    vm_name: str | None = None  # optional `virsh domstate <name>` check
    heartbeat_url: str | None = None
    timeout: float = 3.0


def parse_host_port(spec: str, *, default_port: int = 443) -> tuple[str, int]:
    """Parse `host:port` (or bare `host` using `default_port`)."""
    raw = spec.strip()
    if not raw:
        raise ValueError("host:port cannot be empty")
    if ":" in raw and not raw.startswith("["):
        host, port_s = raw.rsplit(":", 1)
        port = int(port_s)
    elif raw.startswith("[") and "]:" in raw:
        host, port_s = raw[1:].split("]:", 1)
        port = int(port_s)
    else:
        host, port = raw.strip("[]"), default_port
    if not host or not (1 <= port <= 65535):
        raise ValueError(f"Invalid host:port {spec!r}")
    return host, port


def detect_default_gateway(proc_route_path: Path = Path("/proc/net/route")) -> str | None:
    """Parse the IPv4 default gateway from Linux `/proc/net/route` (no subprocess needed)."""
    try:
        lines = proc_route_path.read_text(encoding="ascii").splitlines()
    except OSError:
        return None
    for line in lines[1:]:
        cols = line.split()
        if len(cols) < 4:
            continue
        dest_hex, gw_hex, flags_hex = cols[1], cols[2], cols[3]
        try:
            flags = int(flags_hex, 16)
            if dest_hex == "00000000" and (flags & 0x2):  # RTF_GATEWAY
                gw_int = int(gw_hex, 16)
                return socket.inet_ntoa(struct.pack("<L", gw_int))
        except (ValueError, OSError):
            continue
    return None


def probe_tcp(host: str, port: int, timeout: float = 3.0) -> bool:
    """Return True if a TCP connection succeeds within `timeout` seconds."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def probe_ping(host: str, timeout: float = 2.0) -> bool:
    """Return True if a single ICMP echo reply returns from `host`."""
    wait = max(1, int(round(timeout)))
    try:
        res = subprocess.run(
            ["ping", "-c", "1", "-W", str(wait), host],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout + 2.0,
            check=False,
        )
        return res.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def probe_tailscale(timeout: float = 3.0) -> bool:
    """Return True if `tailscale status --json` reports BackendState == Running."""
    try:
        res = subprocess.run(
            ["tailscale", "status", "--json"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if res.returncode != 0:
            return False
        data = json.loads(res.stdout)
        return data.get("BackendState") == "Running"
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return False


def probe_virsh_vm(vm_name: str, timeout: float = 3.0) -> bool:
    """Return True if libvirt reports the named VM as `running`."""
    try:
        res = subprocess.run(
            ["virsh", "domstate", vm_name],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return res.returncode == 0 and res.stdout.strip().lower() == "running"
    except (OSError, subprocess.SubprocessError):
        return False


def send_heartbeat(url: str, timeout: float = 5.0) -> bool:
    """Send a best-effort HTTP GET heartbeat (Healthchecks.io / Uptime Kuma compatible)."""
    req = urllib.request.Request(url, headers={"User-Agent": "pingmy/0.1"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return 200 <= resp.status < 400
    except OSError as exc:
        log.warning("Heartbeat ping failed (%s): %s", url, exc)
        return False


def evaluate_probes(cfg: ProbeConfig) -> StatusCode | None:
    """Run probes in root-cause order; return None if healthy, or the highest-priority failure."""
    wan_ok = any(probe_tcp(h, p, timeout=cfg.timeout) for h, p in cfg.wan_targets)
    if not wan_ok:
        # Distinguish dead local router/link from upstream ISP outage.
        router = cfg.router or detect_default_gateway()
        if router is None:
            return StatusCode.ROUTER_DOWN
        if not probe_ping(router, timeout=cfg.timeout):
            return StatusCode.ROUTER_DOWN
        return StatusCode.ISP_DOWN

    if cfg.check_tailscale and not probe_tailscale(timeout=cfg.timeout):
        return StatusCode.TAILSCALE_DOWN

    if cfg.vm_name and not probe_virsh_vm(cfg.vm_name, timeout=cfg.timeout):
        return StatusCode.VM_DOWN

    if cfg.vm_target is not None:
        vm_host, vm_port = cfg.vm_target
        if not probe_tcp(vm_host, vm_port, timeout=cfg.timeout):
            return StatusCode.VM_DOWN

    return None

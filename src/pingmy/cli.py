"""Command-line interface for pingmy."""

from __future__ import annotations

import argparse
import base64
import json
import logging
import signal
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from pingmy import __version__
from pingmy.agent import run_agent
from pingmy.codes import StatusCode, parse_code
from pingmy.hci import (
    DryRunBroadcaster,
    HCIBroadcaster,
    HCIError,
    build_advertise_sequence,
)
from pingmy.keys import (
    DEFAULT_ACCOUNT_PATH,
    DEFAULT_BUCKET_SECONDS,
    DEFAULT_SECRET_PATH,
    bucket_for_time,
    derive_codebook,
    derive_key,
    generate_secret,
    load_secret,
    write_secret_file,
)
from pingmy.probes import DEFAULT_WAN_TARGETS, ProbeConfig, parse_host_port
from pingmy.watcher import (
    login_interactive,
    parse_home_fence,
    query_findmy,
    run_watch,
    send_ntfy,
)


def _configure_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )


def _cmd_init(args: argparse.Namespace) -> int:
    secret = generate_secret()
    out = write_secret_file(Path(args.secret), secret, force=args.force)
    print(f"Wrote 32-byte master secret to {out} (mode 0600).")
    print("Copy this exact file to your external watcher (or export PINGMY_SECRET):")
    if args.print_secret:
        print(f"  PINGMY_SECRET={base64.b64encode(secret).decode('ascii')}")
    else:
        print("  (pass --print-secret if you want it echoed to stdout)")
    return 0


def _cmd_keys(args: argparse.Namespace) -> int:
    secret = load_secret(Path(args.secret) if args.secret else None)
    if args.bucket is not None:
        current_bucket = args.bucket
    else:
        ts = args.at if args.at is not None else time.time()
        current_bucket = bucket_for_time(ts, bucket_seconds=args.bucket_seconds)

    rows = []
    for offset in range(args.buckets):
        b = current_bucket - offset
        if b < 0:
            break
        for dk in derive_codebook(secret, b):
            rows.append(
                {
                    "bucket": dk.bucket,
                    "code": dk.code.name,
                    "code_hex": f"0x{dk.code.value:02x}",
                    "mac": dk.mac_address,
                    "adv_key_b64": dk.adv_key_b64,
                    "hashed_adv_key_b64": dk.hashed_adv_key_b64,
                    "ble_adv_hex": dk.ble_adv_payload().hex(),
                }
            )

    if args.json:
        print(json.dumps(rows, indent=2))
        return 0

    print(f"{'BUCKET':<8} {'CODE':<15} {'MAC':<18} {'ADV KEY (base64)':<40} {'HASH (prefix)'}")
    for r in rows:
        print(
            f"{r['bucket']:<8} {r['code']:<15} {r['mac']:<18} "
            f"{r['adv_key_b64']:<40} {r['hashed_adv_key_b64'][:16]}..."
        )
    return 0


def _cmd_advertise(args: argparse.Namespace) -> int:
    if args.stop:
        if args.dry_run:
            print("[dry-run] LE Set Advertising Enable (disable)")
            return 0
        with HCIBroadcaster(args.hci) as bc:
            bc.stop()
        print(f"Stopped BLE advertising on hci{args.hci}.")
        return 0

    if not args.code:
        raise ValueError("Provide a status CODE (e.g. TEST_PING) or pass --stop.")

    secret = load_secret(Path(args.secret) if args.secret else None)
    code = parse_code(args.code)
    bucket = (
        args.bucket
        if args.bucket is not None
        else bucket_for_time(bucket_seconds=args.bucket_seconds)
    )
    key = derive_key(secret, bucket, code)

    if args.dry_run:
        print(f"Key:     {code.name} (0x{code.value:02x}) bucket={bucket}")
        print(f"MAC:     {key.mac_address}")
        print(f"AdvKey:  {key.adv_key_b64}")
        print(f"Hash:    {key.hashed_adv_key_b64}")
        print(f"Payload: {key.ble_adv_payload().hex()}")
        print("HCI commands:")
        for cmd in build_advertise_sequence(key, interval_ms=args.interval_ms):
            print(f"  0x{cmd.opcode:04x}  {cmd.name:<34}  {cmd.to_packet().hex()}")
        return 0

    stopping = False

    def _on_signal(signum: int, _frame: object) -> None:
        nonlocal stopping
        stopping = True

    prev_int = signal.signal(signal.SIGINT, _on_signal)
    prev_term = signal.signal(signal.SIGTERM, _on_signal)

    with HCIBroadcaster(args.hci, interval_ms=args.interval_ms) as bc:
        try:
            bc.start(key)
            print(
                f"Advertising {code.name} (bucket={bucket}, mac={key.mac_address}) on hci{args.hci}"
                + (f" for {args.duration}s..." if args.duration > 0 else " (Ctrl-C to stop)...")
            )
            deadline = time.monotonic() + args.duration if args.duration > 0 else None
            while not stopping:
                if deadline is not None and time.monotonic() >= deadline:
                    break
                time.sleep(0.5)
        finally:
            bc.stop()
            signal.signal(signal.SIGINT, prev_int)
            signal.signal(signal.SIGTERM, prev_term)
    return 0


def _cmd_agent(args: argparse.Namespace) -> int:
    secret = load_secret(Path(args.secret) if args.secret else None)
    wan_targets = (
        tuple(parse_host_port(t, default_port=443) for t in args.wan_targets.split(","))
        if args.wan_targets
        else DEFAULT_WAN_TARGETS
    )
    vm_target = parse_host_port(args.vm_target, default_port=22) if args.vm_target else None
    cfg = ProbeConfig(
        router=args.router,
        wan_targets=wan_targets,
        check_tailscale=args.check_tailscale,
        vm_target=vm_target,
        vm_name=args.vm_name,
        heartbeat_url=args.heartbeat_url,
        timeout=args.probe_timeout,
    )
    broadcaster = (
        DryRunBroadcaster(interval_ms=args.interval_ms)
        if args.dry_run
        else HCIBroadcaster(args.hci, interval_ms=args.interval_ms)
    )
    run_agent(
        secret,
        broadcaster,
        cfg,
        probe_interval=args.probe_interval,
        fail_threshold=args.fail_threshold,
        bucket_seconds=args.bucket_seconds,
    )
    return 0


def _cmd_login(args: argparse.Namespace) -> int:
    saved = login_interactive(
        Path(args.account),
        anisette_url=args.anisette_url,
        email=args.email,
    )
    print(f"Saved Apple account session to {saved} (mode 0600).")
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    secret = load_secret(Path(args.secret) if args.secret else None)
    codes = [parse_code(c) for c in args.codes.split(",")] if args.codes else None
    since = (
        datetime.now(timezone.utc) - timedelta(minutes=args.since_minutes)
        if args.since_minutes is not None
        else None
    )
    home = parse_home_fence(args.home) if args.home else None

    sightings = query_findmy(
        secret,
        account_path=Path(args.account),
        buckets=args.buckets,
        bucket_seconds=args.bucket_seconds,
        codes=codes,
        since=since,
        home=home,
    )

    if args.json:
        print(json.dumps([s.to_dict() for s in sightings], indent=2))
    elif not sightings:
        print("No Find My sightings found in window.")
    else:
        now = datetime.now(timezone.utc)
        for s in sightings:
            age_m = max(0, int((now - s.timestamp).total_seconds() // 60))
            loc = (
                f"lat={s.latitude:.5f} lon={s.longitude:.5f} ±{s.horizontal_accuracy}m"
                if s.latitude is not None and s.longitude is not None
                else "encrypted"
            )
            dist = f" dist={s.distance_m:.0f}m" if s.distance_m is not None else ""
            print(
                f"{s.timestamp.isoformat()} ({age_m}m ago)  "
                f"{s.code.name:<15} bucket={s.bucket}  {loc}{dist}"
            )
            print(f"  -> {s.code.summary}")

    if sightings and args.ntfy_url:
        latest = sightings[0]
        send_ntfy(
            args.ntfy_url,
            f"pingmy: {latest.code.name}",
            f"{latest.code.summary} (sighted at {latest.timestamp.isoformat()})",
            priority="high",
        )

    return 0 if sightings else 2


def _cmd_watch(args: argparse.Namespace) -> int:
    secret = load_secret(Path(args.secret) if args.secret else None)
    home = parse_home_fence(args.home) if args.home else None
    run_watch(
        secret,
        target=args.target,
        account_path=Path(args.account),
        probe_interval=args.probe_interval,
        grace_seconds=args.grace_minutes * 60.0,
        findmy_interval=args.findmy_interval_minutes * 60.0,
        silence_timeout=args.silence_minutes * 60.0,
        buckets=args.buckets,
        bucket_seconds=args.bucket_seconds,
        home=home,
        ntfy_url=args.ntfy_url,
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="pingmy",
        description="Out-of-band home-server outage canary over Apple's Find My BLE network.",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging")
    sub = p.add_subparsers(dest="command", required=True)

    # init
    sp = sub.add_parser("init", help="Generate a 0600 shared master secret")
    sp.add_argument("--secret", default=str(DEFAULT_SECRET_PATH), help="Secret file path")
    sp.add_argument("--force", action="store_true", help="Overwrite existing secret")
    sp.add_argument("--print-secret", action="store_true", help="Echo base64 secret to stdout")
    sp.set_defaults(func=_cmd_init)

    # keys
    sp = sub.add_parser("keys", help="Print derived P-224 keys and 31-byte BLE payloads")
    sp.add_argument("--secret", default=None, help="Secret file path (or PINGMY_SECRET env)")
    sp.add_argument("--bucket", type=int, default=None, help="Explicit UTC bucket index")
    sp.add_argument("--at", type=float, default=None, help="Unix timestamp to derive keys for")
    sp.add_argument("--buckets", type=int, default=1, help="Number of recent buckets to display")
    sp.add_argument("--bucket-seconds", type=int, default=DEFAULT_BUCKET_SECONDS)
    sp.add_argument("--json", action="store_true", help="Output JSON")
    sp.set_defaults(func=_cmd_keys)

    # advertise
    sp = sub.add_parser("advertise", help="Broadcast one status code over Linux raw BLE HCI")
    sp.add_argument("code", nargs="?", help=f"Code: {', '.join(c.name for c in StatusCode)}")
    sp.add_argument("--secret", default=None, help="Secret file path (or PINGMY_SECRET env)")
    sp.add_argument("--hci", type=int, default=0, help="Bluetooth HCI device index (default: 0)")
    sp.add_argument("--interval-ms", type=int, default=2000, help="BLE interval in ms")
    sp.add_argument("--duration", type=int, default=0, help="Seconds to advertise (0 = forever)")
    sp.add_argument("--bucket", type=int, default=None, help="Explicit UTC bucket index")
    sp.add_argument("--bucket-seconds", type=int, default=DEFAULT_BUCKET_SECONDS)
    sp.add_argument("--stop", action="store_true", help="Stop BLE advertising and exit")
    sp.add_argument("--dry-run", action="store_true", help="Print HCI commands without sending")
    sp.set_defaults(func=_cmd_advertise)

    # agent
    sp = sub.add_parser("agent", help="Run home-server outage monitor (BLE silent until failure)")
    sp.add_argument("--secret", default=None, help="Secret file path (or PINGMY_SECRET env)")
    sp.add_argument("--hci", type=int, default=0, help="Bluetooth HCI device index (default: 0)")
    sp.add_argument("--interval-ms", type=int, default=2000, help="BLE interval in ms")
    sp.add_argument("--probe-interval", type=float, default=60.0, help="Seconds between probes")
    sp.add_argument("--probe-timeout", type=float, default=3.0, help="Per-probe timeout seconds")
    sp.add_argument("--fail-threshold", type=int, default=3, help="Failures before BLE broadcast")
    sp.add_argument("--bucket-seconds", type=int, default=DEFAULT_BUCKET_SECONDS)
    sp.add_argument("--router", default=None, help="Router IP (default: auto from /proc/net/route)")
    sp.add_argument("--wan-targets", default=None, help="Comma-separated host:port WAN probes")
    sp.add_argument("--check-tailscale", action="store_true", help="Monitor `tailscale status`")
    sp.add_argument("--vm-target", default=None, help="Optional VM host:port to TCP-probe")
    sp.add_argument("--vm-name", default=None, help="Optional libvirt VM name for `virsh domstate`")
    sp.add_argument("--heartbeat-url", default=None, help="Optional HTTP URL to ping while healthy")
    sp.add_argument("--dry-run", action="store_true", help="Log BLE transitions without HCI access")
    sp.set_defaults(func=_cmd_agent)

    # login
    sp = sub.add_parser("login", help="Sign in with a dedicated burner Apple ID (requires [watch])")
    sp.add_argument("--account", default=str(DEFAULT_ACCOUNT_PATH), help="Account JSON path")
    sp.add_argument("--anisette-url", default=None, help="Optional remote anisette-v3-server URL")
    sp.add_argument("--email", default=None, help="Burner Apple ID email")
    sp.set_defaults(func=_cmd_login)

    # check
    sp = sub.add_parser("check", help="One-shot Find My query for recent outage sightings")
    sp.add_argument("--secret", default=None, help="Secret file path (or PINGMY_SECRET env)")
    sp.add_argument("--account", default=str(DEFAULT_ACCOUNT_PATH), help="Account JSON path")
    sp.add_argument("--buckets", type=int, default=2, help="Number of recent buckets to query")
    sp.add_argument("--bucket-seconds", type=int, default=DEFAULT_BUCKET_SECONDS)
    sp.add_argument("--codes", default=None, help="Comma-separated status codes to check")
    sp.add_argument("--since-minutes", type=float, default=120.0, help="Ignore older sightings")
    sp.add_argument("--home", default=None, help="Optional geofence: LAT,LON[,RADIUS_M]")
    sp.add_argument("--ntfy-url", default=None, help="Optional ntfy URL to alert when sighted")
    sp.add_argument("--json", action="store_true", help="Output JSON")
    sp.set_defaults(func=_cmd_check)

    # watch
    sp = sub.add_parser("watch", help="External two-stage watcher (normal probe -> Find My)")
    sp.add_argument("--target", required=True, help="HTTP(S) URL or tcp://host:port to monitor")
    sp.add_argument("--secret", default=None, help="Secret file path (or PINGMY_SECRET env)")
    sp.add_argument("--account", default=str(DEFAULT_ACCOUNT_PATH), help="Account JSON path")
    sp.add_argument("--probe-interval", type=float, default=60.0, help="Seconds between probes")
    sp.add_argument("--grace-minutes", type=float, default=15.0, help="Wait before Find My queries")
    sp.add_argument("--findmy-interval-minutes", type=float, default=20.0, help="Poll cadence")
    sp.add_argument("--silence-minutes", type=float, default=60.0, help="Silence -> power/crash")
    sp.add_argument("--buckets", type=int, default=2)
    sp.add_argument("--bucket-seconds", type=int, default=DEFAULT_BUCKET_SECONDS)
    sp.add_argument("--home", default=None, help="Optional geofence: LAT,LON[,RADIUS_M]")
    sp.add_argument("--ntfy-url", default=None, help="Optional ntfy URL for push alerts")
    sp.set_defaults(func=_cmd_watch)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    _configure_logging(args.verbose)
    try:
        return int(args.func(args))
    except (
        ValueError,
        FileNotFoundError,
        FileExistsError,
        PermissionError,
        HCIError,
        RuntimeError,
    ) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

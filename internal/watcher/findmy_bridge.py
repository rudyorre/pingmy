"""Embedded thin FindMy.py bridge invoked only by `pingmy login/check/watch`.

Keeps the pingmy Go binary dependency-free on the home server while delegating
Apple's private GSA SRP-6a / 2FA / CoreADI Anisette handshake to upstream FindMy.py.
"""

from __future__ import annotations

import base64
import getpass
import json
import os
import stat
import sys
from datetime import timezone
from pathlib import Path


def _save_account_0600(account, path: Path) -> None:
    path = path.expanduser()
    if not path.parent.exists():
        path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.close(fd)
    account.to_json(tmp)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def _cmd_login(account_path: Path, anisette_url: str, email: str) -> int:
    import findmy

    if not account_path.parent.exists():
        account_path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)

    if anisette_url:
        anisette = findmy.RemoteAnisetteProvider(anisette_url)
    else:
        anisette = findmy.LocalAnisetteProvider(libs_path=account_path.parent / "ani_libs.bin")

    account = findmy.AppleAccount(anisette)
    user = email or input("Burner Apple ID email: ").strip()
    password = getpass.getpass("Password: ")

    state = account.login(user, password)
    if state == findmy.LoginState.REQUIRE_2FA:
        methods = list(account.get_2fa_methods())
        if not methods:
            raise RuntimeError("Apple requested 2FA, but no 2FA methods were returned.")
        for idx, m in enumerate(methods):
            if isinstance(m, findmy.SyncTrustedDeviceSecondFactor):
                label = "Trusted Apple device"
            elif isinstance(m, findmy.SyncSmsSecondFactor):
                label = f"SMS ({m.phone_number})"
            else:
                label = repr(m)
            print(f"  [{idx}] {label}")
        choice = 0 if len(methods) == 1 else int(input("Select 2FA method index: ").strip())
        chosen = methods[choice]
        chosen.request()
        code = input("Enter 6-digit 2FA code: ").strip()
        state = chosen.submit(code)

    if state != findmy.LoginState.LOGGED_IN:
        raise RuntimeError(f"Apple login did not complete (final state: {state})")

    _save_account_0600(account, account_path)
    print(f"Saved Apple account session to {account_path} (mode 0600).")
    return 0


def _cmd_fetch(account_path: Path) -> int:
    import findmy

    if not account_path.exists():
        raise FileNotFoundError(
            f"Apple account state not found at {account_path}. Run `pingmy login` first."
        )
    mode = stat.S_IMODE(account_path.stat().st_mode)
    if mode & 0o077:
        raise PermissionError(
            f"Refusing to read group/world-accessible account file {account_path} "
            f"(mode {oct(mode)}; run `chmod 600 {account_path}`)"
        )

    req = json.loads(sys.stdin.read())
    account = findmy.AppleAccount.from_json(
        account_path,
        anisette_libs_path=account_path.parent / "ani_libs.bin",
    )

    meta_by_kp = {}
    keypairs = []
    for item in req:
        priv = base64.b64decode(item["private_key_b64"])
        kp = findmy.KeyPair(priv, name=f"{item['code']}@{item['bucket']}")
        meta_by_kp[kp] = item
        keypairs.append(kp)

    raw_reports = account.fetch_location_history(keypairs)
    _save_account_0600(account, account_path)

    out = []
    for kp, reports in raw_reports.items():
        meta = meta_by_kp[kp]
        for rep in reports:
            if not rep.is_decrypted and rep.can_decrypt(kp):
                rep.decrypt(kp)
            out.append(
                {
                    "code": meta["code"],
                    "bucket": meta["bucket"],
                    "timestamp": rep.timestamp.astimezone(timezone.utc).isoformat(),
                    "latitude": rep.latitude if rep.is_decrypted else None,
                    "longitude": rep.longitude if rep.is_decrypted else None,
                    "horizontal_accuracy": rep.horizontal_accuracy if rep.is_decrypted else None,
                    "confidence": rep.confidence,
                }
            )

    sys.stdout.write(json.dumps(out))
    return 0


def main() -> int:
    mode = sys.argv[1]
    account_path = Path(sys.argv[2]).expanduser()
    if mode == "login":
        anisette_url = sys.argv[3] if len(sys.argv) > 3 else ""
        email = sys.argv[4] if len(sys.argv) > 4 else ""
        return _cmd_login(account_path, anisette_url, email)
    if mode == "fetch":
        return _cmd_fetch(account_path)
    raise ValueError(f"unknown bridge mode: {mode}")


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        sys.stderr.write(f"findmy bridge error: {exc}\n")
        sys.exit(1)

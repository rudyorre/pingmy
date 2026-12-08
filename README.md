# pingmy

Out-of-band home-server outage canary over Apple's Find My BLE network.

Single-binary, zero-dependency Go (`CGO_ENABLED=0`, standard library only). When a home server goes unreachable, normal monitors only tell you *that* it disappeared—not *why*. `pingmy` stays completely silent over Bluetooth while your internet is healthy (zero Find My API calls), and only broadcasts a deterministic Apple Offline Finding BLE key when a local probe fails. Nearby iPhones relay that key to Apple's Find My servers; your external watcher decodes the status code—or infers a power cut / host lockup from sustained silence.

## How It Works

```text
NORMAL (99.9% of the time)
  [Home Host] ──HTTP ping──► [External Monitor]    (BLE silent · 0 Find My API calls)

OUTAGE (internet/Tailscale/VM probe fails 3x)
  [Home Host] ──BLE 0x12 pubkey(T, code)──► [Nearby iPhone] ──► [Apple Find My]
                                                                       ▲
  [You (ntfy)] ◄──"ISP_DOWN (box alive)"─── [pingmy watch / check] ────┘
```

- **Zero Go dependencies:** Pure Go standard library (`crypto/elliptic.P224()`, `crypto/hmac`, raw Linux `AF_BLUETOOTH`/`BTPROTO_HCI` syscalls). Drop one static binary on your physical KVM host—**no Python, no BlueZ CLI tools, no cgo**.
- **Standard BLE HCI (no Broadcom hacks):** Uses Bluetooth 4.0+ `LE Set Random Address` + `Own_Address_Type=Random` over raw HCI, compatible with Intel, Realtek, Broadcom, MediaTek, and generic USB Bluetooth adapters.
- **Pragmatic Find My bridge on the watcher:** Only `pingmy login`, `check`, and `watch` invoke an embedded thin `FindMy.py` shim (via `uv run --with findmy` or `--python`) so Apple's private GSA SRP-6a / 2FA / Anisette changes stay tracked upstream instead of rotting in custom auth code.
- **Status codes:**
  - `ISP_DOWN` (`0x01`) — local router reachable, WAN probes (`1.1.1.1:443`, `8.8.8.8:443`) failed
  - `ROUTER_DOWN` (`0x02`) — local gateway/LAN unreachable
  - `TAILSCALE_DOWN` (`0x03`) — WAN up, `tailscale status --json` not running
  - `VM_DOWN` (`0x04`) — physical host up, target VM (`--vm-name` / `--vm-target`) down
  - `TEST_PING` (`0xFE`) — manual or weekly end-to-end relay self-test
  - *Silence* (~45–60m with no Find My sighting) — infer apartment power outage or physical host crash

## Build & Install

```bash
make              # vet + test + static binary at ./bin/pingmy
make install      # installs to ~/.local/bin/pingmy
```

Or directly:

```bash
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o ~/.local/bin/pingmy ./cmd/pingmy
```

## 5-Minute End-to-End Test (M0)

1. **Generate the shared secret** (copy `~/.config/pingmy/secret` to both machines with `chmod 600`):
   ```bash
   pingmy init
   pingmy keys
   ```
2. **Dry-run the exact HCI packets** (works on any OS, including macOS or VMs without Bluetooth):
   ```bash
   pingmy advertise TEST_PING --dry-run
   ```
3. **Broadcast `TEST_PING` from your physical Linux host** (stop `bluetoothd` if nothing else uses BT on the server):
   ```bash
   sudo systemctl stop bluetooth
   sudo pingmy advertise TEST_PING --hci 0 --duration 900
   ```
4. **Authenticate a dedicated burner Apple ID on your watcher** (requires `uv` or a Python env with `findmy` installed) and verify the sighting (~2–15 minutes once an iPhone passes near the server):
   ```bash
   pingmy login
   pingmy check --since-minutes 30
   ```

## Running in Production

- **Physical host (`agent`):** Copy the static `pingmy` binary to `/usr/local/bin/pingmy` and use [`deploy/pingmy-agent.service`](deploy/pingmy-agent.service) + optional weekly [`deploy/pingmy-selftest.timer`](deploy/pingmy-selftest.timer). Running on the bare-metal KVM host gives direct Bluetooth access and adds `VM_DOWN` coverage (`--vm-name devbox` or `--vm-target 192.168.122.x:22`).
- **External watcher (`watch`):** Run on a cheap VPS / cloud host outside your apartment:
  ```bash
  pingmy watch \
    --target https://your-home-endpoint.example \
    --grace 15m \
    --findmy-interval 20m \
    --silence 60m \
    --home 37.7749,-122.4194,500 \
    --ntfy-url https://ntfy.sh/your-private-topic
  ```

## Caveats & Safety

- **Use a dedicated burner Apple ID.** Querying Apple's private Find My endpoints too aggressively can trigger account locks; `pingmy watch` only polls Apple during confirmed outages (default every 20 minutes).
- **Overnight latency.** In an apartment, relay latency is typically 2–15 minutes, but can stretch longer overnight when neighbors' phones are idle.
- **Never commit secrets.** `~/.config/pingmy/secret` and `~/.config/pingmy/account.json` are enforced `0600` and listed in `.gitignore`.

## License

[MIT](LICENSE)

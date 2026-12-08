# pingmy

Out-of-band home-server outage canary over Apple's Find My BLE network.

When a home server goes unreachable, normal monitors only tell you *that* it disappeared—not *why*. `pingmy` stays completely silent over Bluetooth while your internet is healthy (zero Find My API calls), and only broadcasts a deterministic Apple Offline Finding BLE key when a local probe fails. Nearby iPhones relay that key to Apple's Find My servers; your external watcher decodes the status code—or infers a power cut / host lockup from sustained silence.

## How It Works

```text
NORMAL (99.9% of the time)
  [Home Host] ──HTTP ping──► [External Monitor]    (BLE silent · 0 Find My API calls)

OUTAGE (internet/Tailscale/VM probe fails 3x)
  [Home Host] ──BLE 0x12 pubkey(T, code)──► [Nearby iPhone] ──► [Apple Find My]
                                                                       ▲
  [You (ntfy)] ◄──"ISP_DOWN (box alive)"─── [pingmy watch / check] ────┘
```

- **Deterministic P-224 codebook:** Both sides share one 32-byte `master_secret` (`0600`) and derive valid NIST P-224 (`SECP224R1`) keypairs from `HMAC-SHA256(secret, "pingmy:v0:" || bucket || code)` for 6-hour UTC buckets.
- **No `hcitool` / Broadcom hacks:** The Linux broadcaster talks standard Bluetooth 4.0+ LE commands (`LE Set Random Address` + `Own_Address_Type=Random`) over Python's built-in `AF_BLUETOOTH` (`BTPROTO_HCI`) socket—compatible with Intel, Realtek, Broadcom, MediaTek, and generic USB Bluetooth adapters.
- **Status codes:**
  - `ISP_DOWN` (`0x01`) — local router reachable, WAN probes (`1.1.1.1:443`, `8.8.8.8:443`) failed
  - `ROUTER_DOWN` (`0x02`) — local gateway/LAN unreachable
  - `TAILSCALE_DOWN` (`0x03`) — WAN up, `tailscale status` not running
  - `VM_DOWN` (`0x04`) — physical host up, target VM (`--vm-name` / `--vm-target`) down
  - `TEST_PING` (`0xFE`) — manual or weekly end-to-end relay self-test
  - *Silence* (~45–60m with no Find My sighting) — infer apartment power outage or physical host crash

## Install

```bash
# Home server (broadcaster only — single dependency: cryptography)
uv pip install .

# External watcher / dev machine (adds FindMy.py)
uv pip install '.[watch]'
```

## 5-Minute End-to-End Test (M0)

1. **Generate the shared secret** (copy `~/.config/pingmy/secret` to both machines with `chmod 600`):
   ```bash
   pingmy init
   pingmy keys
   ```
2. **Dry-run the exact HCI packets** (works anywhere, even inside a VM without Bluetooth):
   ```bash
   pingmy advertise TEST_PING --dry-run
   ```
3. **Broadcast `TEST_PING` from your physical Linux host** (stop `bluetoothd` if nothing else uses BT on the server):
   ```bash
   sudo systemctl stop bluetooth
   sudo pingmy advertise TEST_PING --hci 0 --duration 900
   ```
4. **Authenticate a dedicated burner Apple ID on your watcher** and verify the sighting (~2–15 minutes once an iPhone passes near the server):
   ```bash
   pingmy login
   pingmy check --since-minutes 30
   ```

## Running in Production

- **Physical host (`agent`):** See [`deploy/pingmy-agent.service`](deploy/pingmy-agent.service) and optional weekly [`deploy/pingmy-selftest.timer`](deploy/pingmy-selftest.timer). Running on the bare-metal KVM host instead of inside a guest VM gives direct Bluetooth access and adds `VM_DOWN` coverage (`--vm-name devbox` or `--vm-target 192.168.122.x:22`).
- **External watcher (`watch`):** Run on a cheap VPS / cloud host outside your apartment:
  ```bash
  pingmy watch \
    --target https://your-home-endpoint.example \
    --grace-minutes 15 \
    --findmy-interval-minutes 20 \
    --silence-minutes 60 \
    --home 37.7749,-122.4194,500 \
    --ntfy-url https://ntfy.sh/your-private-topic
  ```

## Caveats & Safety

- **Use a dedicated burner Apple ID.** Querying Apple's private Find My endpoints too aggressively can trigger account locks; `pingmy watch` only polls Apple during confirmed outages (default every 20 minutes).
- **Overnight latency.** In an apartment, relay latency is typically 2–15 minutes, but can stretch longer overnight when neighbors' phones are idle.
- **Never commit secrets.** `~/.config/pingmy/secret` and `~/.config/pingmy/account.json` are enforced `0600` and listed in `.gitignore`.

## License

[MIT](LICENSE)

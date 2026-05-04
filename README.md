# Blackwall

Passive wireless network surveillance and intrusion detection rig with a Cyberpunk 2077-themed HUD.

Built for Kali Linux. Combines Kismet (air monitoring), Bettercap (LAN mapping), tshark (packet capture), and a custom anomaly detection engine into a single live dashboard at `http://localhost:8080/hud.html`.

![Blackwall HUD](docs/screenshot.png)

## What it does

- **Kismet** — passively monitors all 802.11 traffic in range, channel hopping across 2.4 and 5 GHz bands
- **Bettercap** — maps your local network, identifies devices and traffic
- **tshark feed** — live packet stream classified by frame type
- **Blackwall engine** — anomaly detection: deauth floods, evil twins, EAPOL captures, new devices, traffic spikes
- **Cross-referencing** — highlights devices visible in the air that are also on your LAN
- **SQLite logging** — alerts and device sightings persist across reboots
- **Single HUD** — everything in one Cyberpunk-themed dashboard

Fully passive. Does not transmit, scan, or attack — just listens.

## Requirements

- Kali Linux (other distros may work but untested)
- Wireless adapter that supports monitor mode
- `kismet`, `bettercap`, `tshark`, `python3` — installer will offer to install missing ones

## Install

```bash
git clone https://github.com/YOUR_USERNAME/blackwall.git
cd blackwall
./install.sh
```

The installer will:

1. Check and offer to install missing dependencies
2. Create config at `~/.config/blackwall/config.ini`
3. Auto-detect your wireless interface and IP
4. Prompt for Kismet credentials (from `/etc/kismet/kismet.conf`)
5. Set up passwordless sudo for the capture tools
6. Install autostart entries so everything launches on login

## First run

Either reboot, or run manually:

```bash
~/.local/share/blackwall/start.sh
```

Then open `http://localhost:8080/hud.html` in your browser.

## Stopping

```bash
~/.local/share/blackwall/stop.sh
```

## Configuration

Edit `~/.config/blackwall/config.ini`. Important fields:

```ini
[capture]
wlan_interface = wlan0          # your wireless interface
monitor_interface = wlan0mon    # Kismet creates this

[network]
home_subnet = 192.168.1.        # your LAN subnet
my_ip = 192.168.1.19            # your machine's IP

[kismet]
user = admin                    # match /etc/kismet/kismet.conf
password = admin
```

## How the panels work

**Air Networks** — every wireless device Kismet detects, sorted by signal strength. Devices on your home network are pinned to the top with a cyan HOME tag and their LAN IP visible.

**Live Packet Feed** — real 802.11 frames as they happen. DEAUTH and EAPOL frames highlighted in red as potential threats. Home device traffic highlighted in cyan.

**LAN Map** — every device on your local network from Bettercap. Each row shows the device's friendly name (from mDNS or vendor lookup), IP, traffic stats, and whether Kismet has also seen it broadcasting.

**Blackwall** — anomaly alerts. Critical alerts pulse red. Click any device above to inspect it.

## Anomaly types detected

| Category | Severity | Trigger |
|----------|----------|---------|
| DEAUTH_FLOOD | CRITICAL | 10+ deauth frames from one source in 30s |
| DEAUTH_SPIKE | HIGH | 5+ deauth frames in 30s |
| EVIL_TWIN | CRITICAL/HIGH | Same SSID broadcast by a new BSSID |
| EAPOL_HANDSHAKE | HIGH | WPA handshake observed (capturable for cracking) |
| PROBE_SCAN | MEDIUM | Device probing 20+ different SSIDs |
| NEW_AIR_DEVICE | LOW | First sighting of a new MAC |
| NEW_LAN_HOST | MEDIUM | New device joined your LAN |
| TRAFFIC_SPIKE | HIGH | 5MB+ burst from a single host |

## Database

All alerts and device sightings are logged to SQLite at `~/.local/share/blackwall/blackwall.db`.

Query examples:

```bash
sqlite3 ~/.local/share/blackwall/blackwall.db \
  "SELECT severity, category, title, ts FROM alerts ORDER BY epoch DESC LIMIT 20"

sqlite3 ~/.local/share/blackwall/blackwall.db \
  "SELECT mac, ssid, vendor, times_seen FROM devices_seen ORDER BY times_seen DESC LIMIT 20"
```

## Architecture

```
                  ┌──────────────────────────────────────────┐
                  │            Browser HUD (8080)            │
                  └────────────────┬─────────────────────────┘
                                   │
                  ┌────────────────▼─────────────────────────┐
                  │       Unified Proxy (proxy.py)           │
                  └────┬──────────┬──────────┬──────────┬────┘
                       │          │          │          │
                  ┌────▼───┐  ┌───▼────┐ ┌───▼────┐ ┌───▼─────┐
                  │ Kismet │  │Bettercap│ │ tshark │ │Blackwall│
                  │ :2501  │  │ :8081  │ │ :8082  │ │ :8083   │
                  └────────┘  └────────┘ └────────┘ └────┬────┘
                                                         │
                                                    ┌────▼─────┐
                                                    │ SQLite DB│
                                                    └──────────┘
```

## Important notes

- **This is for monitoring your own network.** Use against networks you don't own is illegal in most jurisdictions.
- All components are **passive** — they listen only. No probing, no transmitting, no attacks.
- The HUD binds to `127.0.0.1` only — not exposed to the network.
- SQLite database can grow large over time. Vacuum it periodically: `sqlite3 ~/.local/share/blackwall/blackwall.db "VACUUM"`

## License

MIT — do whatever you want with it.

## Credits

Built on Kismet, Bettercap, tshark, and the broader open-source defensive security ecosystem.

Cyberpunk 2077 aesthetic inspiration: CD Projekt RED.

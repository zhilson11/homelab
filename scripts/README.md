# Custom scripts (sanitized)

Sanitized copies of the lab's custom automation. They are published for reference and reuse. Site-specific values have been replaced with environment variables or `<PLACEHOLDERS>`.

| Path | Purpose | Runs as |
|---|---|---|
| `quarantine-pipeline/scan.py` | Sandboxed verdict scanner for downloaded media | Unprivileged `quarantine-scan` user via `systemd-run` |
| `quarantine-pipeline/pull.py` | Trusted one-way puller: poll, stabilize, scan, verify, copy, clean up | root on the Proxmox host, systemd timer every 2 min |
| `ct197-netmon/monitor.py` | Download container security monitor (firewall drops, client drift, VPN health) | root on the Proxmox host, timer every 2 min |
| `iot-netmon/monitor.py` | IoT VLAN lateral-probe and scan-burst monitor from router syslog in Loki | root on the Proxmox host, timer every 2 min |
| `systemd/*.service`, `*.timer` | Example units for the timers above | systemd |

## Placeholders and environment variables

| Name | Used by | Meaning |
|---|---|---|
| `QBIT_CTID` | pull.py, ct197-netmon | Proxmox container ID of the download client (the lab uses 197, hence the monitor name) |
| `RADARR_CTID`, `SONARR_CTID` | pull.py | Container IDs of the movie/TV managers, used for post-import cleanup |
| `NTFY_URL` | all alerting scripts | Base URL of your ntfy server, e.g. `https://ntfy.example.home`. If unset, alerts are logged/printed instead of sent |
| `NTFY_TOPIC` | all alerting scripts | ntfy topic. When unset, the scripts default to `homelab-infra`. In the lab, `ct197-netmon` and `iot-netmon` set this to `homelab-security`, and CrowdSec publishes there too. Quarantine and other infrastructure alerts stay on `homelab-infra` |
| `NTFY_TOKEN` | all alerting scripts | Optional ntfy access credential, read from the environment only. Never commit it |
| `EXPECTED_OUTBOUND_HOSTS` | ct197-netmon | Comma-separated `/32` list the VPN container is allowed to reach on the LAN: `<DNS_VIP>/32,<PROXY_IP>/32,<SONARR_IP>/32,<RADARR_IP>/32` |
| `<GLUETUN_ENV_FILE>` | ct197-netmon | Path inside the download container to the Gluetun settings env file |
| `LOKI_URL` | iot-netmon | Loki base URL, `<LOKI_URL>` e.g. `http://<LOKI_HOST>:3100` |
| `IOT_CIDR` | iot-netmon | IoT VLAN subnet (example default `10.50.0.0/24`) |
| `IOT_GW` | iot-netmon | IoT VLAN router address (default: first address of `IOT_CIDR`) |
| `IOT_IFACE` | iot-netmon | Router interface name for the IoT VLAN (default `eth3.50`) |
| `IOT_STATIC_HOSTS` | iot-netmon | Optional JSON map of static IoT IPs to friendly names |

Other assumptions:

- Quarantine dataset mounted at `/tank/quarantine`; media library mounted at `/mnt/truenas/media-library` with `incoming-movies` and `incoming-tv` folders; media files owned by UID/GID 1000.
- qBittorrent reachable on `127.0.0.1:8080` inside its container with local authentication bypass for localhost.
- The download container is named `gluetun`/`qbittorrent` in Docker; Gluetun settings expose `VPN_PORT_FORWARDING` and `FIREWALL_OUTBOUND_SUBNETS`.
- Proxmox firewall log at `/var/log/pve-firewall.log`.
- EdgeRouter syslog in Loki under `job="edgerouter/syslog"`.

## How they work

### `scan.py`
Takes a file or directory and an `--allowed-root`. Rejects path traversal, symlinks, special files and external hardlinks. Applies extension and MIME allow/deny lists, scans with ClamAV (`clamdscan`, streamed, capped at 24 MiB), and validates videos with `ffprobe` (real video stream, duration > 60 s). Prints one JSON verdict and exits 0 on PASS, 1 on REJECT.

```bash
python3 scan.py --allowed-root /tank/quarantine /tank/quarantine/radarr/<item>
```

### `pull.py`
Timer entry point. Guards free space, finds completed torrents inside quarantine, waits for 5 minutes of stability, runs `scan.py` inside a `systemd-run` sandbox (`PrivateNetwork=yes`, `ProtectSystem=strict`, `NoNewPrivileges=yes`, read-only quarantine). Rejected items go to `.rejected` with an alert. Passed items are copied as `.partial`, verified by size and read-back SHA-256, atomically renamed, logged, and only then is the quarantine source deleted.

```bash
python3 pull.py                                   # one timer cycle
python3 pull.py --import-one /tank/quarantine/radarr/<item> --category radarr --no-delete-source
```

### `ct197-netmon/monitor.py`
Checks new Proxmox outbound DROP log lines for the download container (cursor on inode + offset, rotation aware), qBittorrent upload/lockdown settings through its local API, and Gluetun health, `tun0`, port forwarding and LAN allow-list drift. 15-minute cooldown per alert signature.

```bash
python3 monitor.py --dry-run --no-save
```

### `iot-netmon/monitor.py`
Queries Loki for router firewall drops sourced from the IoT VLAN (`IOT_LATERAL` on `eth3.50`; see [docs/02-network-and-vlans.md](../docs/02-network-and-vlans.md)), filters routine IoT chatter, alerts on lateral probes and management-port probes, and detects port-scan / host-sweep bursts in a 5-minute window. Builds friendly host names from DHCP ACK log lines. Lab alerts use the `homelab-security` topic.

```bash
python3 monitor.py --self-test
LOKI_URL=http://<LOKI_HOST>:3100 python3 monitor.py --dry-run
```

## Differences from the production copies

- Notifications originally went through an internal helper module; the published versions post directly to ntfy using environment variables.
- Internal IP addresses, hostnames and device names were replaced by environment variables, placeholders or documentation examples.
- Hard-coded container IDs were replaced by environment variables.

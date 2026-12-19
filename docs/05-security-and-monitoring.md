# Layer 4 - Security and Monitoring

## Defense in depth

| Control | Where | What it does |
|---|---|---|
| Inter-VLAN firewall | EdgeRouter X | Default-drop between VLANs; IoT, Cameras and Guest cannot initiate into internal networks |
| Per-guest firewall | Proxmox | Default DROP inbound, group-based least privilege, egress tiers (`zt-apt`, `zt-web`) |
| Unprivileged LXC | Proxmox | Container root maps to an unprivileged host UID |
| Download isolation | CT197 + `tank/quarantine` | VPN-only egress, LAN limited to 4 `/32` hosts, noexec dataset, sandboxed scanning |
| Detection | `ct197-netmon`, `iot-netmon` | Alerts on blocked lateral probes and scan bursts |
| Patch hygiene | `/opt/homelab-updates/` | Version watch and controlled update windows with snapshot + rollback |

## Download container lockdown (CT197)

- qBittorrent runs beside **Gluetun** (VPN client). All download traffic leaves through the VPN tunnel.
- **VPN port forwarding is off**, and qBittorrent is configured for zero seeding: upload limit minimal, no active uploads, DHT/PEX/LSD/UPnP disabled, filename blocklist enabled.
- Gluetun's outbound LAN allow-list was narrowed from whole subnets to **four exact `/32` hosts**: the DNS VIP, the reverse proxy, Sonarr and Radarr.
- Proxmox outbound DROP rules for internal ranges are logged so blocked lateral probes are visible.

## `ct197-netmon`

Runs every 2 minutes on the Proxmox host. Alerts to ntfy with a 15-minute per-signature cooldown.

1. **Firewall drops:** tails `/var/log/pve-firewall.log` from a saved inode/offset cursor (handles rotation) and reports new outbound drops from the download container's interface, ignoring multicast/broadcast noise.
2. **qBittorrent drift:** checks upload speed spikes, upload limit, max active uploads, DHT/PEX/LSD/UPnP, and blocklist state.
3. **Gluetun health:** container health, `tun0` present, `VPN_PORT_FORWARDING=off`, configured outbound subnets and the live iptables LAN allow-list match the expected `/32` set.

Note: probes originating inside the qBittorrent/Gluetun network namespace are stopped by Gluetun's own firewall before they reach Proxmox, so they are blocked but do not create a Proxmox log line.

## `iot-netmon`

Runs every 2 minutes on the Proxmox host and queries Loki for EdgeRouter syslog firewall drop/reject events sourced from the IoT VLAN (50).

- **Alerts** on unicast drops from IoT toward internal RFC1918 networks, and on attempts against router management ports (tagged `[MGMT]`, higher priority).
- **Burst detection:** 5+ distinct internal ports (port scan) or 3+ distinct internal targets (host sweep) from one IoT host within 5 minutes raises a high-priority scan-burst alert.
- **Noise filtering:** multicast, broadcast, IGMP, mDNS, SSDP, NetBIOS and DHCP are ignored; IoT-to-IoT traffic is ignored unless it targets the router.
- **Friendly names:** builds an IP-to-hostname map from DHCP ACK lines in Loki, refreshed hourly, plus optional static names.
- **Deduplication:** 30-minute cooldown per (source, destination, protocol, port); 15-minute burst cooldown per source.
- Includes a `--self-test` mode with synthetic log lines and a `--dry-run` mode.

Dependency: the IoT rulesets on the EdgeRouter must have drop logging enabled for these events to reach Loki.

## Observability stack

| Component | Role |
|---|---|
| **Grafana** | Dashboards for metrics and logs, including a **NOC kiosk** dashboard for an always-on wall display |
| **Prometheus** | Metrics scraping (node_exporter, textfile collectors for backup freshness, WAN counters, thin-pool usage, NOC metrics) with blackbox probes |
| **Loki + Alloy** | Central logs: EdgeRouter syslog, reverse-proxy logs, AdGuard query logs, system logs |
| **LibreNMS** | SNMP monitoring of network devices and hosts using **SNMPv3** |
| **Uptime Kuma** | Service uptime checks; an off-host Kuma watchdog on the Incus Pi covers the case where the Proxmox host is down |
| **ntfy** | Push notifications; infrastructure alerts go to an infra topic, plus a quiet critical-only topic for phone alerts |
| **Public status page** | Sanitized static page on GitHub Pages, updated hourly by one-way push |
| **Network probes** | Dedicated containers measure closet network and Wi-Fi metrics, including last-hour throughput shown on the status page |

## Automated patching / updates

`/opt/homelab-updates/` contains the update orchestrator:

- **Daily watch:** checks app and OS versions, notifies via ntfy.
- **Weekly apply window:** updates only apps marked auto-safe, taking a ZFS snapshot first and rolling back on failure.
- **Weekly OS report:** summarizes pending OS updates.

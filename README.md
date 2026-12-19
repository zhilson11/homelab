# Home Lab: Layered Infrastructure Portfolio

A self-hosted home lab built around a single Proxmox VE host, segmented VLANs, a zero-trust per-guest firewall, and a defense-in-depth security pipeline. This repository documents the lab **layer by layer, from hardware up to applications**, and includes sanitized copies of the custom automation that runs it.

> **Sanitization note.** Every address, hostname, and identifier in this repository is a placeholder or a documentation example. Internal networks are written as `10.x.y.0/24` keyed by VLAN ID (for example VLAN 20 = `10.x.20.0/24`). No credentials, keys, serial numbers, MAC addresses, public IPs, or personal information are included.

## At a glance

| Area | Summary |
|---|---|
| Hypervisor | Proxmox VE 9.3.1 on a Supermicro 1U server (Xeon E3-1230 v6, 32 GiB RAM) |
| Workloads | ~55 LXC containers, almost all **unprivileged**, one app per container (migrated off k3s) |
| Storage | Local ZFS mirror pool `tank` (~928 GiB usable) + TrueNAS over a dedicated 10 GbE storage link |
| Network | EdgeRouter X with 10 VLANs, UniFi switching/Wi-Fi, AdGuard Home HA pair behind a keepalived VIP |
| Remote access | Tailscale mesh with two HA subnet routers; no inbound ports opened for admin |
| Identity | Authentik SSO, Nginx Proxy Manager front door, internal step-ca PKI, Vaultwarden, PAM broker |
| Security | Isolated quarantine download pipeline, `ct197-netmon`, `iot-netmon`, default-DROP guest firewalls |
| Observability | Grafana (incl. NOC kiosk), Prometheus, Loki + Alloy, LibreNMS (SNMPv3), Uptime Kuma, ntfy |
| Backups | Nightly vzdump + Proxmox Backup Server, ZFS snapshots, monthly restore drills, cold Synology copy |
| Off-site | Always-free Oracle Cloud (x2) and Google Cloud (x1) micro instances over Tailscale |

## Layered architecture

```mermaid
flowchart TB
  subgraph L6["Layer 6 - Off-site always-free cloud"]
    OCI1["oci-micro1 (Oracle Always Free)"]
    OCI2["oci-micro2 (Oracle Always Free)"]
    GCP1["gcp-micro1 (Google Cloud Always Free)"]
  end

  subgraph L5["Layer 5 - Services and apps"]
    MEDIA["Media stack: Jellyfin, Sonarr, Radarr, Prowlarr, Bazarr, Jellyseerr"]
    DL["Download client CT197: qBittorrent + Gluetun VPN"]
    APPS["Immich, Paperless-ngx, Syncthing, Kokoro TTS, Homepage, FreePBX, Forgejo"]
    SOD["SOD: Service On Demand wake-on-visit (Incus Pi)"]
  end

  subgraph L4["Layer 4 - Security, quarantine and monitoring"]
    QP["Quarantine pipeline: sandboxed scan + verified one-way pull"]
    MON1["ct197-netmon"]
    MON2["iot-netmon"]
    OBS["Grafana / Prometheus / Loki + Alloy / LibreNMS / Uptime Kuma / ntfy"]
    UPD["Automated update pipeline"]
  end

  subgraph L3["Layer 3 - Identity, proxy and PKI"]
    NPM["Nginx Proxy Manager"]
    AUTH["Authentik SSO"]
    CA["step-ca internal PKI"]
    VW["Vaultwarden"]
    PAM["PAM broker"]
  end

  subgraph L2["Layer 2 - Virtualization, storage and backups"]
    PVE["Proxmox VE 9.3.1 - unprivileged LXC"]
    TANK["ZFS tank (mirror) + tank/quarantine"]
    TN["TrueNAS (NFS, ZFS snapshots)"]
    PBS["Proxmox Backup Server"]
    SYNO["Synology DS220j cold backup"]
  end

  subgraph L1["Layer 1 - Network, VLANs and zero-trust firewall"]
    ER["EdgeRouter X - inter-VLAN firewall, DHCP, syslog"]
    VLANS["VLANs: Infra 10, Mgmt 11, Servers 20, Workstations 30, Kids 40, IoT 50, Cameras 60, Guest 70, VPN 80, Apps 90"]
    DNS["AdGuard Home HA + VIP"]
    TS["Tailscale mesh + HA subnet routers"]
    ZT["Proxmox per-guest firewall: default DROP in"]
  end

  subgraph L0["Layer 0 - Hardware"]
    HW["Supermicro 1U host, TrueNAS, Synology DS220j, 2x Raspberry Pi 4, EdgeRouter X, UniFi APs/switch"]
  end

  L0 --> L1 --> L2 --> L3 --> L4 --> L5
  L1 -.-> TS -.-> L6
  DL --> QP --> MEDIA
```

## Hardware summary

| Device | Role | Key specs |
|---|---|---|
| Supermicro SYS-5019S-MR (X11SSH-F) | Proxmox VE host `pvx` | Xeon E3-1230 v6 (4C/8T), 32 GiB RAM, 4x 500 GB SATA HDD in 2 mirrors + 256 GB NVMe, 2x Intel X550 10 GbE + 2x Intel I210 GbE |
| TrueNAS server | Bulk storage: media library, photos, PBS datastore | ZFS pool served over NFS on a dedicated 10 GbE link |
| Synology DS220j | Cold/offline backup target | Powered off except during scheduled backup windows |
| Raspberry Pi 4 (8 GB) x2 | `dns-pi` (backup DNS, Tailscale subnet router, backup copy) and `incus-pi` (Incus host, SOD waker, off-host Kuma watchdog) | Debian 13, 256 GB NVMe each |
| Ubiquiti EdgeRouter X | Router / inter-VLAN firewall | VLANs, DHCP, forced DNS, syslog to Loki, SNMPv3 |
| UniFi switch + APs | Switching and Wi-Fi | Managed by UniFi Network Application in an LXC |
| Dell OptiPlex 5070 Micro (planned) | Future NAS to replace the Supermicro | Build parked / pending |

Details: [docs/01-hardware.md](docs/01-hardware.md)

## Security highlights

- **Default-deny guest firewalls.** The Proxmox datacenter firewall runs `policy_in: DROP`; every guest gets a shared `zt-base` group (admin SSH, monitoring, DNS) plus only the flows it needs.
- **Egress control.** A `zt-web` group allows apt mirrors and public web only, explicitly dropping RFC1918, CGNAT and link-local destinations first.
- **Isolated download quarantine.** Downloads land on a dedicated ZFS dataset mounted `exec=off, setuid=off, devices=off`, are scanned as an unprivileged user inside a `PrivateNetwork=yes` systemd sandbox (`file`, ClamAV, `ffprobe`), and only reach the media library after byte-size and read-back SHA-256 verification.
- **VPN lockdown.** The download client runs behind Gluetun with port forwarding off, seeding disabled, and LAN egress limited to four specific `/32` hosts.
- **Lateral-movement detection.** `ct197-netmon` watches blocked outbound probes from the download container; `iot-netmon` watches EdgeRouter firewall drops from the IoT VLAN for lateral probes and scan bursts.
- **Least privilege for admin paths.** Hypervisor SSH/UI only from admin sources; privileged storage access goes through a PAM broker.

## Repository layout

```
.
├── README.md                          This overview
├── docs/
│   ├── 01-hardware.md                 Layer 0 - Hardware
│   ├── 02-network-and-vlans.md        Layer 1 - Network, VLANs, zero-trust firewall
│   ├── 03-virtualization-and-storage.md Layer 2 - Proxmox, ZFS, TrueNAS, backups
│   ├── 04-identity-and-proxy.md       Layer 3 - Identity, proxy, PKI
│   ├── 05-security-and-monitoring.md  Layer 4 - Security monitors and observability
│   ├── 06-quarantine-pipeline.md      Layer 4 - Isolated download quarantine
│   ├── 07-services-catalog.md         Layer 5 - Services and apps
│   └── 08-offsite-cloud.md            Layer 6 - Always-free off-site cloud
├── scripts/
│   ├── README.md                      How the custom scripts work + placeholders
│   ├── quarantine-pipeline/           scan.py, pull.py
│   ├── ct197-netmon/monitor.py
│   ├── iot-netmon/monitor.py
│   └── systemd/                       Example timer/service units
├── .gitignore
└── LICENSE                            MIT
```

## License

MIT. See [LICENSE](LICENSE).

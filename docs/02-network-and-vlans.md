# Layer 1 - Network, VLANs and Zero-Trust Firewall

## VLAN architecture

Routing and inter-VLAN policy are enforced on the EdgeRouter X. Addresses below use the documentation pattern `10.x.<VLAN>.0/24`.

| VLAN | Name | Example subnet | Purpose |
|---|---|---|---|
| 10 | Infra | `10.x.10.0/24` | Infrastructure devices: NAS units, Pis, UniFi devices, Proxmox host management |
| 11 | Mgmt | `10.x.11.0/24` | Network device management |
| 20 | Servers | `10.x.20.0/24` | Front door and identity services (NPM, Authentik, step-ca, Vaultwarden, PAM broker, Tailscale router, DNS), Paperless, LibreNMS, Loki |
| 30 | Workstations | `10.x.30.0/24` | Trusted PCs and personal devices |
| 40 | Kids | `10.x.40.0/24` | Children's devices, filtered DNS |
| 50 | IoT | `10.x.50.0/24` | Smart-home devices and TVs; isolated from internal networks |
| 60 | Cameras | `10.x.60.0/24` | IP cameras |
| 70 | Guest | `10.x.70.0/24` | Guest Wi-Fi |
| 80 | VPN | `10.x.80.0/24` | VPN clients |
| 90 | Apps | `10.x.90.0/24` | Application containers: media stack, monitoring, dashboards, Immich, etc. |

Placement rule: physical hosts (Pis, NAS) live on the infrastructure/server side; LXC and Incus application containers live on the Apps VLAN (90). The front door and identity containers are a deliberate exception and sit on the Servers VLAN (20) because they must reach other networks.

The Proxmox bridge `vmbr0` is VLAN-aware; each guest NIC carries a VLAN tag.

## DNS - AdGuard Home with HA

- Two AdGuard Home containers: a master and a hot backup, fronted by a **keepalived virtual IP** so clients have one stable resolver address.
- Configuration is synchronized from master to backup by a scheduled sync job.
- Client groups: **Workstations**, **Kids**, **Everything else**, each with its own filtering policy.
- **Forced DNS:** on IoT, Guest, Kids and other networks the router redirects port 53 (DNAT, no SNAT) to the AdGuard VIP so devices cannot bypass filtering.
- Workstations prefer AdGuard with public resolvers as fallback; Kids use AdGuard first with a family-safe upstream.
- `dns-pi` provides an additional DNS fallback path if the Proxmox host is down.

## Remote access - Tailscale mesh

- Tailscale connects laptops, phones, servers and cloud instances without opening inbound ports.
- **Two HA subnet routers** advertise the home LAN: `lan-router` (LXC on Proxmox, Servers VLAN) and `dns-pi`. If one is offline, remote access continues through the other.
- Admin SSH to cloud instances is only reachable over Tailscale.

## Zero-trust Proxmox firewall

The Proxmox datacenter firewall is enabled with **default DROP inbound** and ACCEPT outbound. Guests are composed from reusable security groups plus per-guest allow rules.

```
# /etc/pve/firewall/cluster.fw (sanitized excerpt)
[OPTIONS]
enable: 1
policy_in: DROP
policy_out: ACCEPT

[GROUP zt-base]  # every guest: admin SSH, monitoring in, DNS out
IN  ACCEPT -source +dc/mgmt    -p tcp -dport 22
IN  ACCEPT -source dc/librenms -p udp -dport 161
IN  ACCEPT -source dc/librenms -p icmp
IN  ACCEPT -source dc/prom     -p icmp
IN  ACCEPT -source dc/kuma     -p icmp
OUT ACCEPT -dest dc/dns_vip    -p udp -dport 53
OUT ACCEPT -dest dc/dns_vip    -p tcp -dport 53

[GROUP zt-apt]   # defined update path: Debian mirrors only
OUT ACCEPT -dest +dc/apt_mirrors -p tcp -dport 80,443

[GROUP zt-web]   # apt + public web (internal ranges excluded)
OUT ACCEPT -dest +dc/apt_mirrors -p tcp -dport 80,443
OUT DROP   -dest 10.0.0.0/8
OUT DROP   -dest 172.16.0.0/12
OUT DROP   -dest 192.168.0.0/16
OUT DROP   -dest 100.64.0.0/10
OUT DROP   -dest 169.254.0.0/16
OUT ACCEPT -p tcp -dport 80,443
```

Principles:

1. **Aliases and IPSets** name every service (`npm`, `dns_vip`, `authentik`, ...) so rules read as intent rather than numbers.
2. **Every guest** attaches `zt-base`; each guest file then allows only its own required flows, e.g. "NPM may reach this app's port", "Sonarr may reach the download client API".
3. **Management plane** (SSH, Proxmox UI 8006) on the host is limited to an `mgmt` IPSet of admin sources, plus explicit health-check sources.
4. **Egress tiers:** locked-down guests get `zt-apt` or `zt-web`, so a compromised container cannot freely reach other internal hosts.
5. **Logging:** inbound drops are logged at `info`; the download container additionally logs outbound drops toward internal ranges for `ct197-netmon`.

### Example: download container (CT197)

```
[OPTIONS]
enable: 1
policy_in: DROP
policy_out: DROP

[RULES]
GROUP zt-base
IN  ACCEPT -source dc/npm       -p tcp -dport 8080   # reverse proxy backend
IN  ACCEPT -source dc/sonarr    -p tcp -dport 8080   # download client API
IN  ACCEPT -source dc/radarr    -p tcp -dport 8080
IN  ACCEPT -source dc/prowlarr  -p tcp -dport 8080
IN  ACCEPT -source dc/unpackerr -p tcp -dport 8080
OUT ACCEPT -dest dc/sonarr      -p tcp -dport 8989   # import notify
OUT ACCEPT -dest dc/radarr      -p tcp -dport 7878
OUT ACCEPT -dest dc/npm         -p tcp -dport 443
OUT ACCEPT -p udp -dport <VPN_PORT>                  # VPN tunnel to provider
OUT ACCEPT -p udp -dport 123                         # NTP
OUT DROP -dest 10.0.0.0/8      -log info             # logged for ct197-netmon
OUT DROP -dest 172.16.0.0/12   -log info
OUT DROP -dest 192.168.0.0/16  -log info
OUT DROP -dest 100.64.0.0/10   -log info
OUT DROP -dest 169.254.0.0/16  -log info
GROUP zt-web
```

## Edge syslog pipeline

```mermaid
flowchart LR
  ER["EdgeRouter X firewall drops + DHCP"] -- "syslog UDP 514" --> AL["Alloy on pvx"]
  AL --> LK["Loki"]
  LK --> GF["Grafana dashboards"]
  LK --> IOT["iot-netmon"]
```

The EdgeRouter ships syslog to the Proxmox host, where Grafana Alloy forwards it to Loki under `job="edgerouter/syslog"`. AdGuard query logs are collected as well, which allows domain-level visibility (top domains, blocked lookups, Kids VLAN breakout) without intercepting HTTPS.

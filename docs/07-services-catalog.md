# Layer 5 - Services and Apps

Inventory from `pct list` / `pct config` on the Proxmox host. `qm list` shows no QEMU VMs. "SOD" marks containers that are stopped while idle and started on demand.

## Platform migration: k3s to per-app LXCs

The lab previously ran applications on a k3s cluster. It has been migrated to **one unprivileged LXC per application**, which is simpler to firewall per guest, back up per guest, and reason about. The old k3s node container is stopped.

## Container catalog

| ID | Name | State | VLAN | Purpose |
|---|---|---|---|---|
| 100 | hcc | stopped | 20 | Legacy helper container |
| 101 | librenms | running | 20 | LibreNMS SNMP monitoring |
| 165 | k3s-05 | stopped | 20 | Retired k3s node (migration source) |
| 166 | webhost | stopped | 20 | Web host (moved to Incus Pi) |
| 167 | postiz | stopped | 20 | Social media scheduler (retired) |
| 168 | paperless | running | 20 | Paperless-ngx document management |
| 169 | tvremote | stopped | 20 | TV remote web app (SOD) |
| 170 | xtool | running | 20 | Swift/xtool iOS build environment |
| 171 | ct-loki | running | 20 | Loki log store |
| 172 | ct-forgejo | running | 20 | Forgejo git hosting / issues |
| 173 | guacdesk | stopped | 20 | Remote desktop gateway (SOD) |
| 174 | kids-desktop | stopped | 40 | Kids desktop (SOD) |
| 175 | ct-telemetry | running | 90 | Telemetry collector |
| 176 | reading-quest | running | 90 | Reading app |
| 177 | gridfinity-studio | stopped | 90 | Gridfinity design tool (SOD) |
| 178 | docuseal | stopped | 90 | Document signing (SOD) |
| 179 | open-webui | stopped | 90 | LLM web UI (SOD) |
| 180 | ollama | stopped | 90 | Local LLM runtime (SOD) |
| 181 | aide | stopped | 90 | Assistant service (SOD) |
| 182 | ntfy | running | 90 | ntfy push notification server |
| 183 | chirpstack | stopped | 90 | LoRaWAN network server (retired) |
| 184 | peppermint | stopped | 90 | Ticket desk (being replaced by Forgejo Issues) |
| 185 | ct-waker | stopped | 90 | Legacy waker |
| 186 | ntfy-peppermint-bridge | running | 90 | Alert bridge |
| 188 | closet-network-probes | running | 90 | Network probe metrics |
| 189 | closet-wifi-metrics | running | 90 | Wi-Fi metrics |
| 190 | prometheus | running | 90 | Prometheus metrics |
| 191 | grafana | running | 90 | Grafana dashboards + NOC kiosk |
| 192 | prowlarr | running | 90 | Indexer manager |
| 193 | flaresolverr | running | 90 | Indexer helper proxy |
| 194 | sonarr | running | 90 | TV library manager |
| 195 | radarr | running | 90 | Movie library manager |
| 196 | bazarr | running | 90 | Subtitle manager |
| 197 | qbittorrent | running | 90 | Download client behind Gluetun VPN (quarantine) |
| 198 | unpackerr | running | 90 | Archive extraction for imports |
| 199 | jellyfin | running | 90 | Media server |
| 200 | dns | running | 20 | AdGuard Home master |
| 201 | jellyseerr | running | 90 | Media request portal |
| 202 | jellystat | stopped | 90 | Playback stats (replaced by Jellyfin plugin) |
| 203 | radarr-import | running | 90 | Import helper |
| 205 | immich | running | 90 | Photo library |
| 206 | homepage | running | 90 | Homepage dashboard |
| 207 | recyclarr | running | 90 | Quality profile sync for Sonarr/Radarr |
| 208 | tailscale-router | running | 20 | Tailscale subnet router (`lan-router`) |
| 209 | authentik | running | 20 | Authentik SSO |
| 210 | vaultwarden | running | 20 | Vaultwarden password manager |
| 211 | pam-broker | running | 20 | PAM broker |
| 212 | step-ca | running | 20 | step-ca internal PKI |
| 213 | npm | running | 20 | Nginx Proxy Manager |
| 214 | freepbx | stopped | 90 | FreePBX phone system (**sunset / decommissioned**, autostart off; retained on disk, not deleted) |
| 215 | portainer | running | 20 | Portainer |
| 216 | unifi | running | Infra | UniFi Network Application |
| 217 | syncthing | running | 90 | Syncthing file sync (replaced Nextcloud) |
| 218 | batcharr | running | 90 | Batch media helper |
| 229 | dns-ha | running | 20 | AdGuard Home backup |
| 230 | pbs | running | 90 | Proxmox Backup Server |
| 231 | kokoro-tts | running | 90 | Kokoro text-to-speech |
| 232 | crowdsec | running | 90 | CrowdSec defensive IDS, watch-and-alert only (see [09-security-log-pipeline-and-crowdsec.md](09-security-log-pipeline-and-crowdsec.md)) |

## Sunset services

- **FreePBX (CT214)** has been **sunset**. The container is stopped, autostart is disabled, and the disk is retained. It is no longer part of the active stack and has been removed from the public status page. Its security log shipper and CrowdSec `asterisk` collection are no longer active.

## Kids VLAN internet switch

A dedicated unprivileged LXC on the Apps VLAN (90) is the phone UI for Kids VLAN internet. It is separate from `kids-desktop` (CT174).

| Control | Behavior |
|---|---|
| ON / OFF | Immediate. OFF runs the EdgeRouter forced command: temporary kernel drop, flush of active Kids VLAN WAN conntrack, then the saved firewall rule. ON withdraws the saved rule and any temporary kernel drop still installed |
| Refresh | Reloads the live router state into the page |
| Schedule | Optional. A cron schedule on this container calls the same forced command |

The SSH key installed on the EdgeRouter is restricted to that forced command. Devices on the Kids VLAN (40) cannot reach the UI. The router sequence is in [02-network-and-vlans.md](02-network-and-vlans.md).

## Media stack

```mermaid
flowchart LR
  JS["Jellyseerr requests"] --> SO["Sonarr"] & RA["Radarr"]
  PR["Prowlarr + FlareSolverr"] --> SO & RA
  SO & RA --> QB["qBittorrent + Gluetun (CT197)"]
  QB --> QZ["Quarantine pipeline"]
  QZ --> IN["Media library incoming folders (TrueNAS)"]
  IN --> SO & RA
  SO & RA --> JF["Jellyfin"]
  BA["Bazarr"] --> JF
  RC["Recyclarr"] --> SO & RA
```

## SOD - Service On Demand

- Opening the URL of a stopped SOD service wakes its container behind a loading screen that shows timing from URL open to app ready.
- A SOD container unused by an end user for 48 hours is shut down automatically.
- A manual **Shut off** control gracefully stops SOD containers (never deletes them).
- The SOD waker runs on the **Incus Pi**, off the main hypervisor, and uses the Proxmox API with narrowly scoped firewall access.

## Incus Pi containers

The Incus Pi hosts light, always-on services that should survive a Proxmox outage: the SOD waker, the off-host Uptime Kuma watchdog, and small always-on apps such as the web host and messaging bridges. Its app backups are pulled to the Proxmox host nightly.

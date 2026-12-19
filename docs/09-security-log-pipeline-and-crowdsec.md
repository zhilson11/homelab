# Layer 4 - Security Log Pipeline, CrowdSec IDS and IoT Monitoring

This page documents the detection layer on top of the controls in [05-security-and-monitoring.md](05-security-and-monitoring.md): a read-only application security log pipeline into Loki, a CrowdSec intrusion-detection engine that runs in **watch-and-alert mode only**, and IoT VLAN drop logging from the dedicated `IOT_LATERAL` ruleset.

## Overview

```mermaid
flowchart LR
  subgraph SRC["Log sources"]
    APP["Application security logs<br/>(9 read-only seclog-ship@ shippers)"]
    ERS["EdgeRouter SSH / firewall syslog"]
    JRN["LXC systemd journals"]
  end
  APP --> AL["Grafana Alloy on the Proxmox host"]
  ERS --> AL
  JRN --> AL
  AL --> LK["Loki"]
  LK --> CS["CrowdSec IDS (CT232)<br/>watch-and-alert, 0 bouncers"]
  LK --> IOT["iot-netmon"]
  CS -- "metrics :6060" --> PM["Prometheus job=crowdsec"]
  PM --> GF["Grafana: CrowdSec Overview"]
  CS -- "homelab-security" --> NT["ntfy homelab-security"]
  IOT -- "homelab-security" --> NT
  MON["ct197-netmon"] -- "homelab-security" --> NT
```

Every step above is read-only with respect to the monitored systems: the pipeline copies log lines and never changes application configuration or firewall policy on the monitored guests. `IOT_LATERAL` itself is router policy, documented in [02-network-and-vlans.md](02-network-and-vlans.md).

## Read-only application security log pipeline

A templated systemd unit, `seclog-ship@<source>`, runs on the Proxmox host. Each instance follows one application's security-relevant log (or journal) **read-only** from the guest's ZFS subvolume or the host journal and writes a normalized stream that Grafana Alloy ships into Loki. No firewall changes were needed to add these streams.

| Shipper | Source | Events of interest |
|---|---|---|
| NPM access / error | Nginx Proxy Manager | Requests, 4xx probes, proxy errors |
| Proxmox `pveproxy` / `pvedaemon` | Proxmox host | Web UI / API access and authentication |
| Proxmox Backup Server auth | PBS container | Backup-server authentication |
| Authentik | Authentik container | SSO logins and failures |
| Vaultwarden | Vaultwarden container | Password-manager logins and failures |
| Jellyfin | Jellyfin container | Media-server authentication |
| Immich | Immich container | Photo-library authentication |
| Paperless | Paperless-ngx container | Document-management authentication |
| Forgejo | Forgejo container | Git hosting authentication |

In addition, **EdgeRouter SSH** events and the **systemd journals of the LXC containers** feed Loki, so host-level SSH authentication is covered alongside the application logs.

> The FreePBX/Asterisk shipper that was part of the initial rollout was retired when FreePBX was sunset (see [07-services-catalog.md](07-services-catalog.md)), leaving the 9 active shippers above.

## CrowdSec defensive IDS (CT232)

| Item | Detail |
|---|---|
| Placement | CT232 `crowdsec`: **unprivileged Debian 12 LXC** on the Apps VLAN (90), Proxmox firewall enabled |
| Version | CrowdSec 1.8.3 |
| Mode | **Detection and alerting only.** No bouncers are installed (0 bouncers), so CrowdSec never blocks traffic automatically |
| Input | Loki acquisition: reads the security log streams in Loki over the network |
| Metrics | Prometheus scrapes CT232 on port 6060 as `job="crowdsec"` |
| Dashboards | Grafana **CrowdSec Overview** dashboard (32 panels): engine health, lines read/parsed, parser and whitelist hits, buckets, alerts, LAPI activity |
| Notifications | Alerts are pushed to the **`homelab-security`** ntfy topic, separate from `homelab-infra` |

### Collections

CrowdSec parses each source with free Hub collections matched to the application:

- Added with the log expansion: `nginx-proxy-manager`, `proxmox`, `proxmox-backup`, `authentik`, `vaultwarden`, `jellyfin`, `immich`, `paperless-ngx`, `gitea` (for Forgejo).
- The `asterisk` collection was installed for FreePBX and became inactive when FreePBX was sunset.
- Plus the baseline collections installed with the engine (SSH and Linux authentication among them).

### Trusted-source whitelist

By default CrowdSec whitelists all private (RFC 1918) addresses, which would silently ignore every event from inside the LAN. The default private-range whitelist was removed and replaced with a narrow custom whitelist parser, `homelab-trusted-vlan`, that trusts only:

- the **Workstations VLAN (30)**, `10.x.30.0/24`, the trusted admin network, and
- loopback (`127.0.0.0/8`, `::1`).

Events from **every other VLAN and every external IP** are passed to the detection scenarios and can raise alerts. Non-VLAN noise filters (for example public DNS resolvers and known benign crawlers) are unchanged.

Verification after the change: a test failed login from the Workstations VLAN was ignored as trusted, while the same failure from another VLAN and a proxy 404 probe from a non-trusted VLAN reached the detection buckets. In a five-minute live sample, 386 of 447 parsed lines were evaluated by detection and only 2 were whitelisted.

### Known limitations

- This Proxmox version logs failed logins without the client IP, so those lines are parsed but cannot raise IP-based alerts.
- CrowdSec is intentionally **not** enforcing. Moving to automatic blocking would require adding a bouncer and is a separate decision.

## Security alert routing

Security detections use their own ntfy topic so they are not mixed with ordinary infrastructure notifications.

| Source | What it reports | Topic |
|---|---|---|
| CrowdSec (CT232) | Brute force, scans, and authentication abuse. Watch-only: 0 bouncers, no automatic blocks | `homelab-security` |
| `iot-netmon` | IoT lateral probes, router management-port probes, and scan bursts from `IOT_LATERAL` drops | `homelab-security` |
| `ct197-netmon` | Blocked outbound and lateral probes from the download container, plus VPN and client drift | `homelab-security` |
| Other lab alerts | Backups, updates, quarantine rejects, and service notifications | `homelab-infra` |

The sanitized copies of `ct197-netmon` and `iot-netmon` still default `NTFY_TOPIC` to `homelab-infra` when the variable is unset. In the lab both monitors set `NTFY_TOPIC=homelab-security`. See [scripts/README.md](../scripts/README.md).

## IoT VLAN drop logging and lateral isolation

`IOT_LATERAL` is the IoT VLAN ruleset and is not shared with Guest. Policy details, including the allow list, are in [02-network-and-vlans.md](02-network-and-vlans.md). In short, IoT-initiated traffic toward internal VLANs is allowed only for established/related flows, DNS to the AdGuard VIP, and one narrow smart-speaker exception. Every other such flow is dropped and logged.

### Drop logging

The drop rules log, and the change is saved so it survives a reboot. Logged drops reach Loki through the EdgeRouter syslog pipeline (`job="edgerouter/syslog"`) and are picked up by `iot-netmon`, which alerts on IoT lateral probes, router management-port probes, and scan bursts. Those alerts go to `homelab-security`.

- Default-policy logging stays off. Allowed flows, including ordinary IoT internet traffic, do not flood syslog.
- `iot-netmon` alerts only on IoT sources.
- Only probes the firewall drops produce log lines. Traffic matching an allow never reaches the monitor.

Before `IOT_LATERAL`, IoT devices were blocked from Management, Infrastructure, and Servers, and could still reach Workstations, Kids, and Apps. The dedicated ruleset closes that remaining lateral path.

## Related

- [02-network-and-vlans.md](02-network-and-vlans.md) - `IOT_LATERAL`, the Kids VLAN internet switch, and the EdgeRouter syslog pipeline
- [05-security-and-monitoring.md](05-security-and-monitoring.md) - `iot-netmon`, `ct197-netmon`, and the observability stack
- [07-services-catalog.md](07-services-catalog.md) - container inventory, including CT232 and the FreePBX sunset

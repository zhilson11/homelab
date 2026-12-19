# Layer 6 - Off-Site Always-Free Cloud

Goal: move off-site monitoring and redundancy off home hardware using **only always-free** cloud tiers, with no paid services.

| Instance | Provider | Tier | Role |
|---|---|---|---|
| `oci-micro1` | Oracle Cloud | Always Free (AMD micro) | Off-site monitoring / redundancy |
| `oci-micro2` | Oracle Cloud | Always Free (AMD micro) | Off-site monitoring / redundancy |
| `gcp-micro1` | Google Cloud | Always Free (e2-micro) | Off-site config vault, git mirror, dead-man alerting |

## Connectivity and exposure

```mermaid
flowchart LR
  subgraph Home
    PVE["Proxmox host"]
    TSR["Tailscale subnet routers"]
  end
  subgraph Cloud["Always-free cloud"]
    O1["oci-micro1"]
    O2["oci-micro2"]
    G1["gcp-micro1"]
  end
  O1 & O2 & G1 <-- "Tailscale mesh" --> TSR
  G1 -- "nightly pull over SSH (forced command, read-only)" --> PVE
```

- All cloud instances join the **Tailscale** mesh. Administrative SSH is reachable only over Tailscale.
- Oracle security lists allow no public SSH; remaining public ingress is limited to what Tailscale needs for direct connections plus path-MTU ICMP.
- Cloud instances act as external observers, so an outage at home can still be detected and alerted.

## Off-site config vault and git mirror (`gcp-micro1`)

- A restricted SSH key on the cloud instance can only invoke a **forced-command export** on the Proxmox host. The export is read-only with respect to home state and offers fixed subcommands (configuration vault, router config staging, git bundle).
- Nightly pulls store a copy of key configuration and a mirror of git repositories off-site.
- A **dead-man** check alerts if expected heartbeats or pulls stop arriving.
- Off-site alerting uses ntfy so notifications still arrive if home services are down.

## Cost controls

- Only Always Free shapes are used; billing alerts / budget safeguards are set so the cloud accounts cannot incur charges.

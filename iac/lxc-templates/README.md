# Unprivileged LXC provisioning standard (sanitized)

`provision-unprivileged-lxc.sh` shows how the lab creates application
containers: **one unprivileged LXC per app**, on the Apps VLAN, firewalled from
the first boot.

## Standard

| Setting | Value | Why |
|---|---|---|
| Privilege | `--unprivileged 1` | Container root maps to an unprivileged host UID |
| OS | Debian 13 standard template | Minimal, predictable base |
| Network | `bridge=vmbr0`, `tag=90` (Apps VLAN), static IP, `firewall=1` | VLAN segmentation plus per-guest Proxmox firewall |
| DNS | AdGuard VIP (`DNS_VIP`) | Filtered, HA resolver |
| Features | `nesting=1,keyctl=1` | Needed when the app runs Docker inside the LXC |
| Resources | Explicit cores / memory / swap / disk limits | Noisy-neighbour protection on a single host |
| Boot | `onboot: 1` | Services return after host restarts |
| SSH | Key-only root login (`prohibit-password`), passwords disabled | No password auth on the management path |
| Monitoring | `prometheus-node-exporter` installed; Alloy optional | Metrics from day one |
| Firewall file | Default DROP in/out + `GROUP zt-base` | Nothing is reachable until rules are added deliberately |

Guests that need host storage mounts (for example the media library over NFS)
may additionally use UID/GID idmaps; those are app-specific and intentionally
left out of this template.

## Usage

The script is a **dry run by default** and only prints the commands it would run.

```bash
export CTID=240
export CT_HOSTNAME=my-app
export CT_IP=10.x.90.60/24      # placeholder form; use your Apps VLAN subnet
export CT_GW=10.x.90.1
export DNS_VIP=10.x.20.202
export SSH_PUBKEY=/root/.ssh/admin_key.pub

bash provision-unprivileged-lxc.sh           # dry run
bash provision-unprivileged-lxc.sh --apply   # create the container (root on Proxmox)
```

After provisioning, add least-privilege rules to `/etc/pve/firewall/<CTID>.fw`
as shown in [../proxmox-firewall/guest-app.fw.example](../proxmox-firewall/guest-app.fw.example).

# Layer 2 - Virtualization, Storage and Backups

## Proxmox VE 9.3.1

- Single-node Proxmox VE host running **pve-manager/9.3.1**.
- Workloads run as **LXC containers**; there are no running QEMU VMs.
- Almost every container is **unprivileged**. The download container additionally passes `/dev/net/tun` through for its VPN.
- Design direction: **one app per container**. The lab migrated off a k3s cluster to per-app unprivileged LXCs; the old k3s node container is stopped and retained only until retirement is complete.

## Storage

| Storage ID | Type | Backing | Content |
|---|---|---|---|
| `local` | directory | NVMe | ISO images, templates, backups |
| `local-lvm` | LVM-thin | NVMe | VM/container images |
| `tank` | ZFS pool | 4x HDD, striped mirrors | Container root filesystems |
| `tank-media` | directory | `tank` | Templates / ISO |
| `tank-backup` | directory | `tank` | vzdump archives, keep last 2 |
| `pbs-main` | Proxmox Backup Server | PBS datastore on TrueNAS via NFS | Deduplicated backups |

### ZFS pool `tank`

- Striped mirror of two mirrored pairs, ~928 GiB usable, healthy.
- Datasets include per-container subvolumes plus purpose datasets: `tank/loki`, `tank/kuma-backups`, `tank/git-mirrors`, `tank/pve-media`, and **`tank/quarantine`**.
- `tank/quarantine` is created with **`exec=off`, `setuid=off`, `devices=off`** and a 300 GiB quota, so nothing downloaded there can be executed or gain privileges from that dataset. See [06-quarantine-pipeline.md](06-quarantine-pipeline.md).

### Snapshots

- `tank-snapshot.timer` takes rolling snapshots every 6 hours and keeps the last 28 per child dataset (~7 days).
- Only child datasets are snapshotted. The pool root is excluded because it holds vzdump output; snapshots there once pinned pruned backups and filled the pool.
- Datasets can opt out with the user property `homelab:snapshot=off`.

## TrueNAS (NFS)

TrueNAS is mounted by the Proxmox host over the dedicated 10 GbE storage link and re-exported into containers as bind mounts:

| Export | Used by |
|---|---|
| Media library | Jellyfin and the *arr stack; quarantine pipeline writes verified files into `incoming-*` folders |
| Immich library / uploads | Immich (its database stays on TrueNAS by design) |
| Syncthing data | Syncthing |
| PBS datastore | Proxmox Backup Server container |

TrueNAS keeps its own ZFS snapshots of these datasets.

## Backups

```mermaid
flowchart LR
  G["LXC guests"] -- "02:00 vzdump (zstd, keep 2)" --> VD["tank-backup on pvx"]
  G -- "23:00 PBS nightly (snapshot mode)" --> PBS["PBS datastore (TrueNAS NFS)"]
  G -. "nightly copies" .-> PI["dns-pi and incus-pi NVMe backup copies"]
  VD --> SY["Synology DS220j cold copy (scheduled power-on)"]
  PBS --> SY
  RD["Monthly restore drill -> scratch CT, boot check, destroy"] -.-> VD
```

| Job | Schedule | Notes |
|---|---|---|
| `vzdump` job | Daily 02:00 | Snapshot mode, zstd, keep last 2, all guests |
| PBS nightly | Daily 23:00 | Snapshot mode to Proxmox Backup Server 4.x |
| PBS seed | Daily 09:00 window | One-time first-full seeding, smallest guests first; retires itself |
| `pbs-watch` | Every 15 min | Alerts on failed PBS backup/verify/prune/GC tasks; exports metrics |
| Raspberry Pi guest-backup copies | Nightly | Off-host copies on `dns-pi` and `incus-pi`. The secondary copy's log-scan limit was raised so that copy can finish cleanly; both Pi copies now succeed |
| Incus Pi app backups | Nightly | Pulled to the Proxmox host (separate from the guest-backup copy above) |
| Uptime Kuma backup | Daily | Pulled into `tank/kuma-backups` |
| Synology cold copy | Scheduled | Synology powers on, receives rsync copy, powers off |
| Restore drill | Monthly | Restores one rotating small LXC from the newest vzdump into a scratch container with no NIC, boot-checks it, then destroys only the scratch container |
| `/etc/pve` config backup | Scheduled | Host configuration backup |

PBS datastore maintenance (garbage collection) runs daily in the early morning.

Backup freshness metrics, exported for Prometheus from the textfile collector, follow the live guest inventory. Guests that have been removed no longer leave stale series behind.

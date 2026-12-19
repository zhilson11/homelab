# Layer 0 - Hardware

## Proxmox VE host (`pvx`)

Live inventory taken from the host:

| Component | Detail |
|---|---|
| Chassis / board | Supermicro SYS-5019S-MR, X11SSH-F |
| CPU | Intel Xeon E3-1230 v6 @ 3.50 GHz, 4 cores / 8 threads, VT-x |
| Memory | 32 GiB RAM (31 GiB usable), 16 GiB swap |
| Boot / VM storage | 256 GB SK hynix NVMe (BC901), LVM-thin |
| Data pool disks | 4x ~500 GB 2.5" SATA HDD (Hitachi, Seagate x2, Toshiba) |
| SATA controller | Intel C230-series AHCI |
| Network | 2x Intel X550 10 GbE, 2x Intel I210 Gigabit |
| BMC graphics | ASPEED |
| Hypervisor | Proxmox VE 9.3.1 (pve-manager/9.3.1), kernel 7.0.x-pve |

### Disk layout

```
nvme0n1  256 GB NVMe   -> Proxmox OS + local-lvm (thin pool)
sda..sdd 4x 500 GB HDD -> ZFS pool "tank": mirror-0 + mirror-1 (striped mirrors)
```

`zpool list` reports `tank` at ~928 GiB usable, about 54% allocated, HEALTHY; the last scrub completed with 0 errors.

### Network interfaces

| Bridge | Ports | Purpose |
|---|---|---|
| `vmbr0` | 1 GbE NIC | VLAN-aware LAN bridge (VLANs 2-4094) for all guests |
| `vmbr1` | 10 GbE X550 port, MTU 9000 | Dedicated point-to-point storage link to TrueNAS (NFS) |

## Storage appliances

| Device | Role | Notes |
|---|---|---|
| TrueNAS server | Primary bulk storage | Media library, Immich photo library and database, Syncthing data, and the Proxmox Backup Server datastore, all exported over NFS on the 10 GbE storage link. Also keeps its own ZFS snapshots. |
| Synology DS220j | Cold backup target | Normally powered off; powers on on a schedule only to receive its backup copy, then powers down. Holds an off-host copy pulled with rsync. |

## Small hosts

| Device | Role |
|---|---|
| Raspberry Pi 4 Model B, 8 GB (`dns-pi`) | Backup/secondary DNS role, second Tailscale subnet router, and one of the two nightly off-host guest-backup copies on a 256 GB NVMe |
| Raspberry Pi 4 Model B, 8 GB (`incus-pi`) | Incus container host (Docker inside an Incus container, Portainer agent), SOD (Service On Demand) waker, off-host Uptime Kuma watchdog (alerts through the public ntfy.sh service if the in-house ntfy is down), and the other nightly off-host guest-backup copy; 256 GB NVMe |

Both Pis run Debian 13.

## Network hardware

| Device | Role |
|---|---|
| Ubiquiti EdgeRouter X | Internet edge router: VLAN routing, inter-VLAN firewall, DHCP server with reservations, forced-DNS redirection, syslog export, SNMPv3 monitoring |
| UniFi switch | Managed switching, VLAN trunking to the Proxmox host and APs |
| UniFi access points | Indoor AP and outdoor mesh AP for whole-home Wi-Fi with per-VLAN SSIDs |
| UniFi Network Application | Controller runs in an unprivileged LXC on the Proxmox host |

## Planned hardware

| Device | Plan |
|---|---|
| Dell OptiPlex 5070 Micro (MFF) | Being converted into a NAS intended to replace the Supermicro. Build is parked until ready. |

## Design notes

- One primary hypervisor keeps the lab simple to operate; resilience comes from the Pis (off-host monitoring and backup copies), TrueNAS, the cold Synology copy, and always-free cloud instances rather than a second hypervisor.
- The 10 GbE storage link keeps bulk media and backup traffic off the 1 GbE LAN.

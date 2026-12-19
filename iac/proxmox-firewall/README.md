# Proxmox zero-trust firewall (sanitized IaC examples)

These files describe the datacenter and per-guest firewall model used in the
lab, with every real address replaced by a placeholder. They are meant to be
read, adapted and version-controlled, not applied blindly.

| File | Purpose |
|---|---|
| `cluster.fw.example` | Datacenter firewall: default DROP inbound, named aliases, IPSets, shared `zt-*` groups |
| `guest-app.fw.example` | One Apps VLAN (90) guest: default DROP in **and** out, least-privilege peer rules, logged internal drops |

## The model

1. **Default deny.** The datacenter firewall runs `enable: 1`, `policy_in: DROP`.
   Each guest enables its own firewall (`firewall=1` on `net0`) with
   `policy_in: DROP` and, for locked-down guests, `policy_out: DROP`.
2. **Names instead of numbers.** `[ALIASES]` gives every service a name
   (`npm`, `dns_vip`, `sonarr`, ...). Rules reference `dc/<alias>`, so a rule
   reads as intent: "NPM may reach this app".
3. **Shared groups.**
   - `zt-base` is attached by **every** guest: admin SSH from the `mgmt` IPSet,
     monitoring polls/pings, and DNS out to the AdGuard VIP only.
   - `zt-apt` allows only Debian mirrors (an `apt_mirrors` IPSet kept fresh by a
     host timer).
   - `zt-web` allows apt plus public HTTP/HTTPS, but first drops RFC1918,
     CGNAT (`100.64.0.0/10`) and link-local destinations, so "web access" can
     never be used to reach other internal hosts.
4. **Per-guest least privilege.** After `GROUP zt-base`, each guest file lists
   only the inbound peers and outbound dependencies that guest needs. Anything
   else hits the default DROP.
5. **Rule order matters.** Explicit `OUT ACCEPT` rules for internal
   dependencies come **before** the logged internal-range `OUT DROP` rules,
   which come before `GROUP zt-web`.
6. **Logging for detection.** `log_level_in/out: info` plus
   `OUT DROP ... -log info` on internal ranges writes blocked lateral probes to
   `/var/log/pve-firewall.log`, which the lab's monitors watch and alert on.
7. **Management plane.** Admin SSH and the Proxmox UI are limited to the
   `mgmt` IPSet of admin sources.

## Placeholders

| Placeholder | Meaning |
|---|---|
| `10.x.<VLAN>.0/24` | Internal subnet for a VLAN, e.g. Servers VLAN 20 = `10.x.20.0/24`, Apps VLAN 90 = `10.x.90.0/24` |
| `10.x.<VLAN>.<HOST>` | A host in that subnet |
| `10.x.0.0/20` | Summary of all internal VLANs |
| `192.0.2.0/24` | RFC 5737 documentation range standing in for public Debian mirror addresses |

## Adapting

```bash
# Review first; these are examples.
cp cluster.fw.example /root/cluster.fw.new
sed -i 's/10\.x\./10.<YOUR_SECOND_OCTET>./g' /root/cluster.fw.new   # or edit by hand
# Validate by diffing against the live file before replacing anything:
diff -u /etc/pve/firewall/cluster.fw /root/cluster.fw.new
```

Keep a console or out-of-band path open while changing firewall policy, and
change one guest at a time. Back up `/etc/pve/firewall/` before edits.

See also: [Layer 1 - Network, VLANs and zero-trust firewall](../../docs/02-network-and-vlans.md).

#!/usr/bin/env bash
# provision-unprivileged-lxc.sh  (SANITIZED EXAMPLE)
#
# Creates one unprivileged Debian LXC per application on the Apps VLAN (90),
# with the Proxmox guest firewall enabled, resource limits, SSH hardening and
# monitoring readiness (node_exporter installed; Alloy left as an optional step).
#
# Runs on the Proxmox VE host as root. Defaults to a DRY RUN that only prints
# the commands; pass --apply to actually create the container.
#
# All site-specific values are placeholders supplied via environment variables.

set -euo pipefail

usage() {
  cat <<'EOF'
Usage: provision-unprivileged-lxc.sh [--apply] [--help]

Required environment variables:
  CTID          Container ID, e.g. 240
  CT_HOSTNAME   Container hostname, e.g. my-app
  CT_IP         Static address with prefix, e.g. 10.x.90.60/24 (placeholder form)
  CT_GW         Gateway for the Apps VLAN, e.g. 10.x.90.1
  DNS_VIP       DNS resolver address (AdGuard VIP), e.g. 10.x.20.202
  SSH_PUBKEY    Path to the admin PUBLIC key to authorize for root in the CT

Optional environment variables (defaults shown):
  TEMPLATE      local:vztmpl/debian-13-standard_13.6-1_amd64.tar.zst
  STORAGE       tank
  BRIDGE        vmbr0
  VLAN_TAG      90
  CORES         2
  MEMORY_MB     1024
  SWAP_MB       512
  DISK_GB       8
  SEARCHDOMAIN  home
  INSTALL_NODE_EXPORTER  1   (0 to skip)
EOF
}

APPLY=0
for arg in "$@"; do
  case "$arg" in
    --apply) APPLY=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $arg" >&2; usage >&2; exit 2 ;;
  esac
done

: "${TEMPLATE:=local:vztmpl/debian-13-standard_13.6-1_amd64.tar.zst}"
: "${STORAGE:=tank}"
: "${BRIDGE:=vmbr0}"
: "${VLAN_TAG:=90}"
: "${CORES:=2}"
: "${MEMORY_MB:=1024}"
: "${SWAP_MB:=512}"
: "${DISK_GB:=8}"
: "${SEARCHDOMAIN:=home}"
: "${INSTALL_NODE_EXPORTER:=1}"

die() { echo "ERROR: $*" >&2; exit 1; }

for v in CTID CT_HOSTNAME CT_IP CT_GW DNS_VIP SSH_PUBKEY; do
  [[ -n "${!v:-}" ]] || die "$v is required (see --help)"
done

[[ "$CTID" =~ ^[0-9]+$ ]] || die "CTID must be numeric"
[[ "$CT_HOSTNAME" =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?$ ]] || die "CT_HOSTNAME must be a DNS label"
[[ "$VLAN_TAG" =~ ^[0-9]+$ ]] && (( VLAN_TAG >= 1 && VLAN_TAG <= 4094 )) || die "VLAN_TAG out of range"
[[ "$CT_IP" =~ ^[0-9x]+(\.[0-9x]+){3}/[0-9]+$ ]] || die "CT_IP must look like A.B.C.D/NN"
[[ -f "$SSH_PUBKEY" ]] || die "SSH_PUBKEY file not found: $SSH_PUBKEY"
grep -Eq '^(ssh-(ed25519|rsa)|ecdsa-sha2-)' "$SSH_PUBKEY" || die "SSH_PUBKEY does not look like a public key"
if grep -q 'PRIVATE KEY' "$SSH_PUBKEY"; then die "SSH_PUBKEY is a private key; supply the .pub file"; fi

run() {
  if (( APPLY )); then
    printf '+ '; printf '%q ' "$@"; printf '\n'
    "$@"
  else
    printf '[dry-run] '; printf '%q ' "$@"; printf '\n'
  fi
}

if (( APPLY )); then
  [[ $EUID -eq 0 ]] || die "must run as root on the Proxmox host"
  command -v pct >/dev/null || die "pct not found; run on a Proxmox VE host"
  command -v pvesm >/dev/null || die "pvesm not found"
  if pct status "$CTID" >/dev/null 2>&1; then die "CTID $CTID already exists"; fi
  pveam list local | awk '{print $1}' | grep -qx "${TEMPLATE#local:}" \
    || die "template $TEMPLATE not present; download it with: pveam download local <template>"
fi

NET0="name=eth0,bridge=${BRIDGE},firewall=1,tag=${VLAN_TAG},ip=${CT_IP},gw=${CT_GW},type=veth"

echo "== Creating unprivileged LXC ${CTID} (${CT_HOSTNAME}) on VLAN ${VLAN_TAG} =="
run pct create "$CTID" "$TEMPLATE" \
  --hostname "$CT_HOSTNAME" \
  --unprivileged 1 \
  --features nesting=1,keyctl=1 \
  --ostype debian \
  --cores "$CORES" \
  --memory "$MEMORY_MB" \
  --swap "$SWAP_MB" \
  --rootfs "${STORAGE}:${DISK_GB}" \
  --net0 "$NET0" \
  --nameserver "$DNS_VIP" \
  --searchdomain "$SEARCHDOMAIN" \
  --ssh-public-keys "$SSH_PUBKEY" \
  --onboot 1 \
  --start 0 \
  --tags "app" \
  --description "Unprivileged app LXC provisioned by provision-unprivileged-lxc.sh"

echo "== Starting container =="
run pct start "$CTID"

echo "== Base packages =="
run pct exec "$CTID" -- bash -c 'export DEBIAN_FRONTEND=noninteractive; apt-get update -qq && apt-get install -y -qq openssh-server ca-certificates curl'

echo "== SSH hardening =="
SSHD_DROPIN='/etc/ssh/sshd_config.d/10-hardening.conf'
run pct exec "$CTID" -- bash -c "mkdir -p /etc/ssh/sshd_config.d && printf '%s\n' \
  'PermitRootLogin prohibit-password' \
  'PasswordAuthentication no' \
  'KbdInteractiveAuthentication no' \
  'PubkeyAuthentication yes' \
  'X11Forwarding no' \
  'MaxAuthTries 3' > '${SSHD_DROPIN}' && sshd -t && systemctl reload ssh || systemctl restart ssh"

echo "== Patch baseline =="
run pct exec "$CTID" -- bash -c 'export DEBIAN_FRONTEND=noninteractive; apt-get -y -qq upgrade'

if [[ "$INSTALL_NODE_EXPORTER" == "1" ]]; then
  echo "== Monitoring readiness: node_exporter =="
  run pct exec "$CTID" -- bash -c 'export DEBIAN_FRONTEND=noninteractive; apt-get install -y -qq prometheus-node-exporter && systemctl enable --now prometheus-node-exporter'
  echo "   Reminder: allow Prometheus to scrape TCP 9100 in /etc/pve/firewall/${CTID}.fw"
fi

echo "== Guest firewall file =="
FW_FILE="/etc/pve/firewall/${CTID}.fw"
if (( APPLY )) && [[ -e "$FW_FILE" ]]; then
  echo "   $FW_FILE already exists; leaving it unchanged"
else
  echo "   Would write $FW_FILE (default DROP in/out + zt-base); review before enabling traffic"
  if (( APPLY )); then
    cat > "$FW_FILE" <<'EOF'
[OPTIONS]
enable: 1
policy_in: DROP
policy_out: DROP
log_level_in: info
log_level_out: info
macfilter: 1

[RULES]
GROUP zt-base
# Add only the inbound peers and outbound dependencies this app needs.
# GROUP zt-web   # optional egress tier: apt mirrors + public web only
EOF
  fi
fi

echo
echo "Done$( (( APPLY )) || printf ' (dry run; re-run with --apply)')"
echo "Next steps:"
echo "  - Add least-privilege rules to ${FW_FILE} (see iac/proxmox-firewall/guest-app.fw.example)"
echo "  - Optionally install Grafana Alloy and point it at your Loki endpoint"
echo "  - Add the container to backups (vzdump / Proxmox Backup Server) and monitoring targets"

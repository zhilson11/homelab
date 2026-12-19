#!/usr/bin/env python3
"""ct197-netmon: lightweight security monitor for CT197 (qbittorrent + gluetun).

Runs from ct197-netmon.timer on the Proxmox host every 2 minutes. Alerts via ntfy
with a per-signature cooldown. Read-only against CT197 except nothing is changed.

Checks:
  a) Proxmox firewall outbound DROP log lines for CT197 (veth197i0-OUT) since the saved cursor.
  b) qBittorrent upload spike / lockdown drift (via pct exec 197 docker exec qbittorrent).
  c) Gluetun health + tun0 present + VPN_PORT_FORWARDING=off + outbound subnet drift.

Options: --dry-run (never send ntfy, print instead), --no-save (don't update state).
"""
import ipaddress
import json
import os
import re
import subprocess
import sys
import time
from collections import Counter

import urllib.request

STATE_DIR = "/var/lib/ct197-netmon"
STATE = os.path.join(STATE_DIR, "state.json")
FWLOG = "/var/log/pve-firewall.log"
CT = os.environ.get("QBIT_CTID", "197")  # Proxmox container ID of the download client
COOLDOWN = 15 * 60
UP_SPIKE_BPS = 10240
# The only LAN hosts the VPN container may reach, as /32s: DNS resolver, reverse proxy,
# and the two media managers that talk to the download client. Comma-separated in the environment.
EXPECTED_SUBNETS = {s.strip() for s in os.environ.get(
    "EXPECTED_OUTBOUND_HOSTS", "<DNS_VIP>/32,<PROXY_IP>/32,<SONARR_IP>/32,<RADARR_IP>/32").split(",") if s.strip()}

DRY = "--dry-run" in sys.argv
NOSAVE = "--no-save" in sys.argv


def log(*a):
    print(time.strftime("%F %T"), *a, flush=True)


def run(cmd, timeout=60):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def load_state():
    try:
        with open(STATE) as f:
            return json.load(f)
    except Exception:
        return {}


def save_state(st):
    if NOSAVE:
        return
    os.makedirs(STATE_DIR, exist_ok=True)
    tmp = STATE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(st, f, indent=2)
    os.replace(tmp, STATE)


def notify(sig, title, body, prio, st, alerts):
    now = time.time()
    last = st.setdefault("cooldown", {}).get(sig, 0)
    if now - last < COOLDOWN:
        log(f"SUPPRESSED (cooldown) [{sig}] {title}: {body}")
        alerts.append(("suppressed", sig, title))
        return
    if DRY:
        log(f"DRY-RUN would alert [{sig}] p{prio} {title}: {body}")
        alerts.append(("dry", sig, title))
        return
    url = os.environ.get("NTFY_URL", "")
    ok = False
    if not url:
        log("ntfy skipped: NTFY_URL not set")
    else:
        try:
            headers = {"Title": title, "Priority": str(prio), "Tags": "shield"}
            tok = os.environ.get("NTFY_TOKEN", "")
            if tok:
                headers["Authorization"] = "Bearer " + tok
            req = urllib.request.Request(f"{url.rstrip('/')}/{os.environ.get('NTFY_TOPIC', 'homelab-infra')}",
                                         data=body.encode(), headers=headers, method="POST")
            urllib.request.urlopen(req, timeout=15).close()
            ok = True
        except Exception as e:
            log(f"ntfy error: {e}")
    log(f"ALERT {'sent' if ok else 'FAILED'} [{sig}] {title}: {body}")
    alerts.append(("sent" if ok else "failed", sig, title))
    if ok:
        st["cooldown"][sig] = now


def is_noise(dst):
    try:
        ip = ipaddress.ip_address(dst)
    except ValueError:
        return False
    if ip.version == 4:
        if ip in ipaddress.ip_network("224.0.0.0/4") or dst == "255.255.255.255" or dst.endswith(".255"):
            return True
    else:
        if ip.is_multicast:
            return True
    return False


LINE_RE = re.compile(rf"veth{CT}i0-OUT .*? (policy DROP|DROP|REJECT): .*?SRC=(\S+) DST=(\S+).*?PROTO=(\S+)(?:.*?DPT=(\d+))?")


def read_new_fwlines(st):
    try:
        s = os.stat(FWLOG)
    except FileNotFoundError:
        return [], None
    cur = st.get("cursor")
    data = b""
    with open(FWLOG, "rb") as f:
        if cur and cur.get("inode") == s.st_ino and cur.get("offset", 0) <= s.st_size:
            f.seek(cur["offset"])
            data = f.read()
        elif cur and cur.get("inode") != s.st_ino:
            # rotated: finish reading the rotated file if still present
            rot = FWLOG + ".1"
            try:
                rs = os.stat(rot)
                if rs.st_ino == cur["inode"]:
                    with open(rot, "rb") as rf:
                        rf.seek(min(cur.get("offset", 0), rs.st_size))
                        data += rf.read()
            except FileNotFoundError:
                pass
            data += f.read()
        else:
            # first run: start at end, don't alert on history
            f.seek(0, 2)
            data = b""
        end = f.tell() if not (cur and cur.get("inode") != s.st_ino) else s.st_size
    # keep partial trailing line for next run
    if data and not data.endswith(b"\n"):
        cut = data.rfind(b"\n") + 1
        end -= len(data) - cut
        data = data[:cut]
    return data.decode("utf-8", "replace").splitlines(), {"inode": s.st_ino, "offset": end}


def check_fw(st, alerts):
    lines, newcur = read_new_fwlines(st)
    hits = Counter()
    ignored = 0
    for ln in lines:
        m = LINE_RE.search(ln)
        if not m:
            continue
        _act, src, dst, proto, dpt = m.groups()
        if is_noise(dst):
            ignored += 1
            continue
        hits[(dst, dpt or "-", proto)] += 1
    if newcur:
        st["cursor"] = newcur
    total = sum(hits.values())
    log(f"firewall: scanned {len(lines)} new log lines, CT197 outbound drops={total}, ignored multicast/broadcast={ignored}")
    if total:
        parts = [f"{dst}:{dpt}/{proto} x{n}" for (dst, dpt, proto), n in hits.most_common(10)]
        body = f"CT{CT} (download client) had {total} blocked outbound attempt(s): " + ", ".join(parts)
        sig = "fwdrop:" + ",".join(sorted({f"{d}:{p}" for (d, p, _pr) in hits}))[:150]
        notify(sig, "CT197 blocked outbound / lateral probe", body, 4, st, alerts)
    return total


QBIT_PY = (
    "import json,urllib.request\n"
    "p=json.load(urllib.request.urlopen('http://127.0.0.1:8080/api/v2/app/preferences',timeout=20))\n"
    "t=json.load(urllib.request.urlopen('http://127.0.0.1:8080/api/v2/transfer/info',timeout=20))\n"
    "print(json.dumps({'up_info_speed':t.get('up_info_speed'),'connection_status':t.get('connection_status'),"
    "**{k:p.get(k) for k in ['up_limit','max_active_uploads','dht','pex','lsd','upnp','excluded_file_names_enabled']}}))\n"
)


def ct_exec(*args, timeout=60):
    return run(["/usr/sbin/pct", "exec", CT, "--", *args], timeout=timeout)


def check_qbit(st, alerts):
    p = ct_exec("docker", "exec", "qbittorrent", "python3", "-c", QBIT_PY)
    if p.returncode != 0:
        notify("qbit-api", "CT197 monitor: qBittorrent API unreachable", p.stderr.strip()[:300], 4, st, alerts)
        return
    q = json.loads(p.stdout)
    issues = []
    if (q.get("up_info_speed") or 0) > UP_SPIKE_BPS:
        issues.append(f"upload speed {q['up_info_speed']} B/s > {UP_SPIKE_BPS}")
    ul = q.get("up_limit")
    if ul == 0 or (ul is not None and ul > 2048):
        issues.append(f"upload limit {ul} B/s (expected 1..2048)")
    if (q.get("max_active_uploads") or 0) > 0:
        issues.append(f"max_active_uploads={q.get('max_active_uploads')}")
    for k in ("dht", "pex", "lsd", "upnp"):
        if q.get(k) is True:
            issues.append(f"{k} enabled")
    if q.get("excluded_file_names_enabled") is False:
        issues.append("excluded_file_names (blocklist) disabled")
    log(f"qbit: up_speed={q.get('up_info_speed')} up_limit={ul} max_active_uploads={q.get('max_active_uploads')} "
        f"dht={q.get('dht')} pex={q.get('pex')} lsd={q.get('lsd')} upnp={q.get('upnp')} "
        f"blocklist={q.get('excluded_file_names_enabled')} conn={q.get('connection_status')}")
    if issues:
        notify("qbit-lockdown", "CT197 qBittorrent upload spike / lockdown drift", "; ".join(issues), 4, st, alerts)


def check_gluetun(st, alerts):
    issues = []
    p = ct_exec("docker", "inspect", "-f", "{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}}", "gluetun")
    status = p.stdout.strip() if p.returncode == 0 else "missing"
    if "running healthy" not in status:
        issues.append(f"gluetun status '{status}'")
    t = ct_exec("docker", "exec", "gluetun", "ip", "link", "show", "tun0")
    if t.returncode != 0:
        issues.append("tun0 missing")
    e = ct_exec("sh", "-c", "grep -E '^(VPN_PORT_FORWARDING|FIREWALL_OUTBOUND_SUBNETS)=' <GLUETUN_ENV_FILE>")
    env = dict(l.split("=", 1) for l in e.stdout.strip().splitlines() if "=" in l)
    pf = env.get("VPN_PORT_FORWARDING", "").strip()
    if pf != "off":
        issues.append(f"VPN_PORT_FORWARDING={pf or 'unset'}")
    subs = {s.strip() for s in env.get("FIREWALL_OUTBOUND_SUBNETS", "").split(",") if s.strip()}
    if subs != EXPECTED_SUBNETS:
        issues.append(f"FIREWALL_OUTBOUND_SUBNETS drift: {','.join(sorted(subs)) or 'unset'}")
    # live rules: gluetun must not allow a broad LAN subnet
    r = ct_exec("docker", "exec", "gluetun", "iptables", "-S", "OUTPUT")
    live = set(re.findall(r"-d (\S+) -o eth0 -j ACCEPT", r.stdout)) - {"172.19.0.0/16"}
    if r.returncode == 0 and live != EXPECTED_SUBNETS:
        issues.append(f"live gluetun LAN allow-list drift: {','.join(sorted(live)) or 'none'}")
    log(f"gluetun: status='{status}' tun0={'yes' if t.returncode == 0 else 'no'} port_forwarding={pf} "
        f"subnets={','.join(sorted(subs))} live={','.join(sorted(live))}")
    if issues:
        notify("gluetun-health", "CT197 Gluetun / VPN lockdown problem", "; ".join(issues), 5, st, alerts)


def main():
    st = load_state()
    alerts = []
    for fn in (check_fw, check_qbit, check_gluetun):
        try:
            fn(st, alerts)
        except Exception as e:
            log(f"{fn.__name__} error: {type(e).__name__}: {e}")
    save_state(st)
    log(f"done; alerts={len(alerts)}" + (" (dry-run)" if DRY else ""))


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""iot-netmon: EdgeRouter IoT VLAN (eth3.50 / VLAN 50) lateral-probe monitor.

Polls Loki (<LOKI_URL>) for EdgeRouter syslog firewall DROP/REJECT
events originating from the IoT VLAN toward internal RFC1918 subnets or router
management ports, filters routine IoT chatter (multicast/broadcast/mDNS/SSDP/
NetBIOS/IGMP/DHCP), deduplicates with per-(src,dst,proto,dpt) cooldown, detects
port-scan / host-sweep bursts, and alerts via ntfy.
"""

import argparse
import ipaddress
import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request
from collections import defaultdict


# Configuration comes from the environment (see scripts/README.md).
LOKI_URL = os.environ.get("LOKI_URL", "http://<LOKI_HOST>:3100").rstrip("/")
LOKI_QUERY_RANGE = LOKI_URL + "/loki/api/v1/query_range"
NTFY_URL = os.environ.get("NTFY_URL", "")
NTFY_TOPIC = os.environ.get("NTFY_TOPIC", "homelab-infra")
NTFY_TOKEN = os.environ.get("NTFY_TOKEN", "")
IOT_IFACE = os.environ.get("IOT_IFACE", "eth3.50")
STATE_PATH = "/var/lib/iot-netmon/state.json"

IOT_NET = ipaddress.ip_network(os.environ.get("IOT_CIDR", "10.50.0.0/24"))  # example IoT subnet; set IOT_CIDR
IOT_GW = os.environ.get("IOT_GW", str(IOT_NET.network_address + 1))
IOT_PREFIX = ".".join(str(IOT_NET.network_address).split(".")[:3]) + "."
RFC1918_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)

NOISE_PORTS = {67, 68, 137, 138, 1900, 5353}
MGMT_PORTS = {22, 80, 443, 161, 8006, 8443}

COOLDOWN_SEC = 1800        # 30 min per (src, dst, proto, dpt)
BURST_WINDOW_SEC = 300     # 5 min rolling scan/sweep window
BURST_COOLDOWN_SEC = 900   # 15 min per src
BURST_PORT_THRESHOLD = 5   # >= 5 distinct internal ports
BURST_IP_THRESHOLD = 3     # >= 3 distinct internal IPs
DHCP_REFRESH_SEC = 3600    # refresh IoT hostname map hourly

# Optional friendly names for IoT hosts with static leases: {"<IOT_HOST_IP>": "<friendly-name>", ...}
STATIC_HOSTS = json.loads(os.environ.get("IOT_STATIC_HOSTS", "{}"))

FW_RE = re.compile(
    r"^\[(?P<rule>[^\]]+-(?:D|R))\]"
    r"IN=(?P<in_if>\S*)\s+OUT=(?P<out_if>\S*)\s+"
    r".*?\bSRC=(?P<src>\d+\.\d+\.\d+\.\d+)\s+"
    r"DST=(?P<dst>\d+\.\d+\.\d+\.\d+)\b"
    r".*?\bPROTO=(?P<proto>\S+)"
    r"(?:.*?\bSPT=(?P<spt>\d+))?"
    r"(?:.*?\bDPT=(?P<dpt>\d+))?"
)
ICMP_TYPE_RE = re.compile(r"\bTYPE=(\d+)\b")
DHCP_RE = re.compile(
    r"DHCPACK on (" + re.escape(IOT_PREFIX) + r"\d+) to ([0-9a-f:]+)(?: \(([^)]+)\))? via (\S+)"
)


def is_rfc1918(ip_obj):
    return any(ip_obj in net for net in RFC1918_NETS)


def parse_fw_line(line):
    """Parse an EdgeRouter firewall drop/reject line; return event dict or None."""
    m = FW_RE.search(line)
    if not m:
        return None
    d = m.groupdict()
    try:
        src_ip = ipaddress.ip_address(d["src"])
        dst_ip = ipaddress.ip_address(d["dst"])
    except ValueError:
        return None

    # Must originate from IoT VLAN
    if src_ip not in IOT_NET:
        return None

    proto = d["proto"].upper()
    dpt = int(d["dpt"]) if d["dpt"] is not None else None

    # Filter routine IoT chatter
    if dst_ip.is_multicast:
        return None
    if d["dst"] == "255.255.255.255" or d["dst"].endswith(".255"):
        return None
    if proto in ("2", "IGMP"):
        return None
    if dpt in NOISE_PORTS:
        return None

    # Only alert on internal RFC1918 targets or router gateway
    if not is_rfc1918(dst_ip):
        return None
    # Ignore IoT-to-IoT unless targeting the router gateway itself
    if dst_ip in IOT_NET and d["dst"] != IOT_GW:
        return None

    icmp_type = None
    if proto == "ICMP":
        tm = ICMP_TYPE_RE.search(line)
        if tm:
            icmp_type = int(tm.group(1))

    is_mgmt = (dpt in MGMT_PORTS) or (d["dst"] == IOT_GW and dpt != 53)
    return {
        "rule": d["rule"],
        "in_if": d["in_if"],
        "out_if": d["out_if"],
        "src": d["src"],
        "dst": d["dst"],
        "proto": proto,
        "dpt": dpt,
        "icmp_type": icmp_type,
        "is_mgmt": is_mgmt,
    }


def loki_query(query, start_ns, end_ns, limit=2000):
    params = urllib.parse.urlencode({
        "query": query,
        "start": str(start_ns),
        "end": str(end_ns),
        "limit": str(limit),
        "direction": "forward",
    })
    with urllib.request.urlopen(f"{LOKI_QUERY_RANGE}?{params}", timeout=15) as r:
        data = json.loads(r.read().decode("utf-8"))
    rows = []
    for stream in data.get("data", {}).get("result", []):
        for ts_str, line in stream.get("values", []):
            rows.append((int(ts_str), line))
    rows.sort(key=lambda x: x[0])
    return rows


def load_state(path=STATE_PATH):
    try:
        with open(path, "r", encoding="utf-8") as f:
            st = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        st = {}
    st.setdefault("last_ts_ns", 0)
    st.setdefault("cooldowns", {})
    st.setdefault("burst_cooldowns", {})
    st.setdefault("recent_probes", {})  # src -> [[ts_sec, dst, port_key], ...]
    st.setdefault("dhcp_hosts", {})
    st.setdefault("dhcp_refreshed_at", 0)
    return st


def save_state(st, path=STATE_PATH):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(st, f, indent=2, sort_keys=True)
    os.replace(tmp, path)


def refresh_dhcp_hosts(st, now_sec):
    if now_sec - st.get("dhcp_refreshed_at", 0) < DHCP_REFRESH_SEC:
        return
    now_ns = int(now_sec * 1e9)
    start_ns = now_ns - int(7 * 24 * 3600 * 1e9)
    try:
        rows = loki_query(
            '{job="edgerouter/syslog"} |= "DHCPACK on ' + IOT_PREFIX + '"',
            start_ns,
            now_ns,
            limit=1000,
        )
    except Exception as e:
        print(f"warn: dhcp refresh failed: {e}", file=sys.stderr)
        return
    hosts = dict(st.get("dhcp_hosts", {}))
    for _, line in rows:
        m = DHCP_RE.search(line)
        if m:
            ip, mac, name, _ = m.groups()
            if name:
                hosts[ip] = name
            elif ip not in hosts:
                hosts[ip] = f"mac:{mac}"
    for ip, name in STATIC_HOSTS.items():
        if ip not in hosts or hosts[ip].startswith("mac:"):
            hosts[ip] = name
    st["dhcp_hosts"] = hosts
    st["dhcp_refreshed_at"] = now_sec


def host_label(src, dhcp_hosts):
    name = dhcp_hosts.get(src) or STATIC_HOSTS.get(src)
    return f"{name} ({src})" if name else src


def process_events(rows, st, now_sec, send_fn):
    """Process (ts_ns, line) tuples, update state, and emit alerts via send_fn."""
    grouped = defaultdict(lambda: {"count": 0, "rules": set(), "is_mgmt": False})
    recent = st["recent_probes"]

    for ts_ns, line in rows:
        ev = parse_fw_line(line)
        if not ev:
            continue
        ts_sec = ts_ns / 1e9
        port_key = (
            f"{ev['proto']}/{ev['dpt']}"
            if ev["dpt"] is not None
            else (f"ICMP/t{ev['icmp_type']}" if ev["icmp_type"] is not None else ev["proto"])
        )
        key = (ev["src"], ev["dst"], port_key)
        g = grouped[key]
        g["count"] += 1
        g["rules"].add(ev["rule"])
        g["is_mgmt"] = g["is_mgmt"] or ev["is_mgmt"]

        recent.setdefault(ev["src"], []).append([ts_sec, ev["dst"], port_key])

    # Prune old entries in rolling burst window & expired cooldowns
    cutoff = now_sec - BURST_WINDOW_SEC
    for src in list(recent.keys()):
        kept = [item for item in recent[src] if item[0] >= cutoff]
        if kept:
            recent[src] = kept
        else:
            del recent[src]

    st["cooldowns"] = {
        k: v for k, v in st["cooldowns"].items() if now_sec - v < COOLDOWN_SEC
    }
    st["burst_cooldowns"] = {
        k: v for k, v in st["burst_cooldowns"].items() if now_sec - v < BURST_COOLDOWN_SEC
    }

    alerts_sent = 0
    dhcp_hosts = st.get("dhcp_hosts", {})

    # 1. Check port-scan / host-sweep bursts first (higher priority)
    burst_srcs = set()
    for src, items in recent.items():
        distinct_dsts = sorted({it[1] for it in items})
        distinct_ports = sorted({it[2] for it in items})
        if (
            len(distinct_ports) >= BURST_PORT_THRESHOLD
            or len(distinct_dsts) >= BURST_IP_THRESHOLD
        ):
            burst_srcs.add(src)
            if src not in st["burst_cooldowns"]:
                label = host_label(src, dhcp_hosts)
                title = f"IoT VLAN SCAN BURST: {label}"
                msg = (
                    f"IoT host {label} triggered burst threshold in the last 5 min:\n"
                    f"- Distinct internal targets: {len(distinct_dsts)} ({', '.join(distinct_dsts[:10])})\n"
                    f"- Distinct proto/ports: {len(distinct_ports)} ({', '.join(distinct_ports[:15])})\n"
                    f"- Total blocked hits in 5m window: {len(items)}"
                )
                send_fn(NTFY_TOPIC, title, msg, prio=4, tags="rotating_light,shield")
                st["burst_cooldowns"][src] = now_sec
                alerts_sent += 1

    # 2. Per-(src, dst, port_key) lateral probe alerts (with 30-min cooldown)
    for (src, dst, port_key), info in sorted(grouped.items()):
        ckey = f"{src}|{dst}|{port_key}"
        if ckey in st["cooldowns"]:
            continue
        st["cooldowns"][ckey] = now_sec
        # If this src just fired a burst alert in this same pass, avoid double-notifying
        if src in burst_srcs:
            continue
        label = host_label(src, dhcp_hosts)
        mgmt_tag = " [MGMT]" if info["is_mgmt"] else ""
        rules_str = ", ".join(sorted(info["rules"]))
        title = f"IoT lateral probe{mgmt_tag}: {label} -> {dst} ({port_key})"
        msg = (
            f"Source: {label} (IoT VLAN / {IOT_IFACE})\n"
            f"Target: {dst} {port_key}{mgmt_tag}\n"
            f"EdgeRouter rule: {rules_str}\n"
            f"Blocked hits: {info['count']}"
        )
        prio = 4 if info["is_mgmt"] else 3
        tags = "warning,shield"
        send_fn(NTFY_TOPIC, title, msg, prio=prio, tags=tags)
        alerts_sent += 1

    return alerts_sent


def run_self_test():
    """Verify filtering, lateral-probe alerting, mgmt tagging, burst detection, and cooldown."""
    now = 1_766_090_000.0
    ts = lambda off: int((now + off) * 1e9)
    st = {
        "last_ts_ns": 0,
        "cooldowns": {},
        "burst_cooldowns": {},
        "recent_probes": {},
        "dhcp_hosts": {"10.50.0.113": "iot-sensor-a", "10.50.0.151": "iot-sensor-b",
                       "10.50.0.120": "example-3d-printer"},
        "dhcp_refreshed_at": now,
    }
    sent = []

    def fake_send(topic, title, msg, prio=3, tags=""):
        sent.append({"topic": topic, "title": title, "msg": msg, "prio": prio, "tags": tags})

    # 1. Noise-only lines -> 0 alerts
    noise_lines = [
        (ts(-10), "[IOT_IN-default-D]IN=eth3.50 OUT=eth3.20 SRC=10.50.0.113 DST=224.0.0.251 LEN=60 PROTO=UDP SPT=5353 DPT=5353"),
        (ts(-9), "[IOT_LOCAL-default-D]IN=eth3.50 OUT= SRC=10.50.0.113 DST=239.255.255.250 LEN=120 PROTO=UDP SPT=50000 DPT=1900"),
        (ts(-8), "[IOT_LOCAL-default-D]IN=eth3.50 OUT= SRC=10.50.0.113 DST=255.255.255.255 LEN=300 PROTO=UDP SPT=68 DPT=67"),
        (ts(-7), "[IOT_LOCAL-default-D]IN=eth3.50 OUT= SRC=10.50.0.113 DST=10.50.0.255 LEN=78 PROTO=UDP SPT=137 DPT=137"),
        (ts(-6), "[IOT_LOCAL-default-D]IN=eth3.50 OUT= SRC=10.50.0.113 DST=10.20.0.20 LEN=32 PROTO=2"),
        (ts(-5), "[IOT_IN-default-D]IN=eth3.50 OUT=eth0 SRC=10.50.0.113 DST=8.8.8.8 LEN=60 PROTO=TCP SPT=51234 DPT=443"),
    ]
    assert process_events(noise_lines, st, now, fake_send) == 0, f"Expected 0 noise alerts, got {sent}"

    # 2. Genuine lateral probe + router mgmt probe -> 2 alerts
    probe_lines = [
        (ts(-4), "[IOT_IN-20-D]IN=eth3.50 OUT=eth3.20 SRC=10.50.0.113 DST=10.20.0.20 LEN=60 PROTO=TCP SPT=50001 DPT=22"),
        (ts(-3), "[IOT_IN-20-D]IN=eth3.50 OUT=eth3.20 SRC=10.50.0.113 DST=10.20.0.20 LEN=60 PROTO=TCP SPT=50002 DPT=22"),
        (ts(-2), "[IOT_LOCAL-default-D]IN=eth3.50 OUT= SRC=10.50.0.120 DST=10.50.0.1 LEN=60 PROTO=TCP SPT=50003 DPT=443"),
    ]
    assert process_events(probe_lines, st, now, fake_send) == 2, f"Expected 2 probe alerts, got {sent}"
    assert "iot-sensor-a (10.50.0.113)" in sent[0]["title"]
    assert "Blocked hits: 2" in sent[0]["msg"]
    assert "[MGMT]" in sent[0]["title"] and sent[0]["prio"] == 4
    assert "example-3d-printer (10.50.0.120)" in sent[1]["title"]
    assert "[MGMT]" in sent[1]["title"] and sent[1]["prio"] == 4

    # 3. Cooldown check: same probe 60s later -> 0 alerts
    assert process_events(probe_lines[:1], st, now + 60, fake_send) == 0, "Cooldown failed"

    # 4. Port-scan burst: >= 5 distinct ports in 5 min -> high-priority SCAN BURST alert
    burst_lines = [
        (ts(61), "[IOT_IN-20-D]IN=eth3.50 OUT=eth3.20 SRC=10.50.0.151 DST=10.0.0.11 LEN=60 PROTO=TCP SPT=40001 DPT=22"),
        (ts(62), "[IOT_IN-20-D]IN=eth3.50 OUT=eth3.20 SRC=10.50.0.151 DST=10.0.0.11 LEN=60 PROTO=TCP SPT=40002 DPT=80"),
        (ts(63), "[IOT_IN-20-D]IN=eth3.50 OUT=eth3.20 SRC=10.50.0.151 DST=10.0.0.11 LEN=60 PROTO=TCP SPT=40003 DPT=443"),
        (ts(64), "[IOT_IN-20-D]IN=eth3.50 OUT=eth3.20 SRC=10.50.0.151 DST=10.0.0.11 LEN=60 PROTO=TCP SPT=40004 DPT=8006"),
        (ts(65), "[IOT_IN-20-D]IN=eth3.50 OUT=eth3.20 SRC=10.50.0.151 DST=10.0.0.11 LEN=60 PROTO=TCP SPT=40005 DPT=3389"),
    ]
    assert process_events(burst_lines, st, now + 66, fake_send) == 1, f"Expected 1 burst alert, got {sent[2:]}"
    assert "SCAN BURST" in sent[2]["title"] and sent[2]["prio"] == 4
    assert "iot-sensor-b (10.50.0.151)" in sent[2]["title"]

    # 5. Host-sweep burst: >= 3 distinct internal IPs -> high-priority SCAN BURST alert
    sweep_lines = [
        (ts(70), "[IOT_IN-20-D]IN=eth3.50 OUT=eth3.20 SRC=10.50.0.109 DST=10.20.0.20 LEN=60 PROTO=TCP SPT=41001 DPT=53"),
        (ts(71), "[IOT_IN-20-D]IN=eth3.50 OUT=eth3.20 SRC=10.50.0.109 DST=10.0.0.11 LEN=60 PROTO=TCP SPT=41002 DPT=53"),
        (ts(72), "[IOT_IN-20-D]IN=eth3.50 OUT=eth3.20 SRC=10.50.0.109 DST=10.0.0.50 LEN=60 PROTO=TCP SPT=41003 DPT=53"),
    ]
    assert process_events(sweep_lines, st, now + 73, fake_send) == 1
    assert "SCAN BURST" in sent[3]["title"] and "Distinct internal targets: 3" in sent[3]["msg"]

    print(f"SELF-TEST PASSED ({len(sent)} synthetic alerts verified, 0 false positives)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true", help="Run unit tests without sending ntfy")
    ap.add_argument("--dry-run", action="store_true", help="Query Loki but print alerts instead of sending ntfy")
    args = ap.parse_args()

    if args.self_test:
        run_self_test()
        return

    now_sec = time.time()
    now_ns = int(now_sec * 1e9)
    st = load_state()
    refresh_dhcp_hosts(st, now_sec)

    last_ts_ns = st.get("last_ts_ns", 0)
    min_start_ns = now_ns - int(30 * 60 * 1e9)
    if last_ts_ns <= 0:
        start_ns = now_ns - int(10 * 60 * 1e9)
    else:
        start_ns = max(last_ts_ns + 1, min_start_ns)

    if start_ns >= now_ns:
        save_state(st)
        return

    iface_re = IOT_IFACE.replace(".", "\\\\\\\\.")
    prefix_re = IOT_PREFIX.replace(".", "\\\\\\\\.")
    query = '{job="edgerouter/syslog"} |= "SRC=" |~ "IN=' + iface_re + '|SRC=' + prefix_re + '"'
    rows = loki_query(query, start_ns, now_ns, limit=2000)

    def send_fn(topic, title, msg, prio=3, tags=""):
        if args.dry_run or not NTFY_URL:
            print(f"[DRY-RUN] ntfy {topic} p{prio} ({tags}): {title}\n{msg}\n")
            return
        headers = {"Title": title, "Priority": str(prio)}
        if tags:
            headers["Tags"] = tags
        if NTFY_TOKEN:
            headers["Authorization"] = "Bearer " + NTFY_TOKEN
        req = urllib.request.Request(f"{NTFY_URL}/{topic}", data=msg.encode(), headers=headers, method="POST")
        urllib.request.urlopen(req, timeout=15).close()

    alerts = process_events(rows, st, now_sec, send_fn)
    st["last_ts_ns"] = max((r[0] for r in rows), default=now_ns)
    if not args.dry_run:
        save_state(st)
    print(f"iot-netmon: scanned {len(rows)} IoT fw lines, {alerts} alerts, {len(st['dhcp_hosts'])} cached IoT hosts")


if __name__ == "__main__":
    main()

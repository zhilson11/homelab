#!/usr/bin/env python3
"""
Trusted one-way quarantine puller on the Proxmox host.
- Polls qBittorrent (via pct exec <QBIT_CTID> localhost) for completed torrents.
- Enforces low-space guard (<60 GiB pause, >=90 GiB resume).
- Requires 5-minute file stability before scanning.
- Invokes scan.py inside an unprivileged, network-isolated systemd sandbox.
- On REJECT: moves to /tank/quarantine/.rejected, removes torrent (deleteFiles=false), alerts ntfy.
- On PASS: copies ONLY approved files to /mnt/truenas/media-library/incoming-{movies,tv}/ as .partial,
  verifies exact byte size + read-back SHA-256 on NFS, atomically renames, logs manifest,
  deletes quarantine copy, and removes torrent from qBittorrent (deleteFiles=false).
- Post-import cleanup: removes already-imported items from incoming-* after 10 min.
"""
import argparse
import fcntl
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

QUARANTINE_ROOT = Path("/tank/quarantine")
REJECTED_DIR = QUARANTINE_ROOT / ".rejected"
STATE_DIR = Path("/var/lib/quarantine-pipeline")
STABILITY_FILE = STATE_DIR / "stability.json"
STATE_FILE = STATE_DIR / "state.json"
VERIFIED_LOG = STATE_DIR / "verified.jsonl"
REJECTED_LOG = STATE_DIR / "rejections.jsonl"
LOCK_FILE = STATE_DIR / "pull.lock"

MEDIA_ROOT = Path("/mnt/truenas/media-library")
CATEGORY_DEST = {
    "radarr": MEDIA_ROOT / "incoming-movies",
    "tv-sonarr": MEDIA_ROOT / "incoming-tv",
}

LOW_SPACE_PAUSE_BYTES = 60 * (1024 ** 3)
LOW_SPACE_RESUME_BYTES = 90 * (1024 ** 3)
STABILITY_SECONDS = 300
POST_IMPORT_AGE_SECONDS = 600
MEDIA_UID = 1000
MEDIA_GID = 1000


def log(msg: str):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{ts}] {msg}", flush=True)


# ntfy settings come from the environment (see scripts/README.md). No credentials are stored here.
NTFY_URL = os.environ.get("NTFY_URL", "")          # e.g. https://ntfy.example.home
NTFY_TOPIC = os.environ.get("NTFY_TOPIC", "homelab-infra")
NTFY_TOKEN = os.environ.get("NTFY_TOKEN", "")      # optional; read from the environment only
QBIT_CTID = os.environ.get("QBIT_CTID", "<QBIT_CTID>")


def notify_ntfy(title: str, body: str, prio: str = "high"):
    if not NTFY_URL:
        log("ntfy notification skipped: NTFY_URL not set")
        return
    try:
        import urllib.request
        headers = {"Title": title, "Priority": prio, "Tags": "shield"}
        if NTFY_TOKEN:
            headers["Authorization"] = "Bearer " + NTFY_TOKEN
        req = urllib.request.Request(f"{NTFY_URL.rstrip('/')}/{NTFY_TOPIC}", data=body.encode(), headers=headers, method="POST")
        urllib.request.urlopen(req, timeout=15).close()
    except Exception as e:
        log(f"ntfy notification skipped/failed: {e}")


def qbit_api(method: str, endpoint: str, params: dict | None = None):
    py = (
        "import json, sys, urllib.request, urllib.parse\n"
        "method, ep, pjson = sys.argv[1], sys.argv[2], sys.argv[3]\n"
        "url = 'http://127.0.0.1:8080/api/v2/' + ep\n"
        "if method == 'GET':\n"
        "  with urllib.request.urlopen(url, timeout=30) as r: sys.stdout.write(r.read().decode())\n"
        "else:\n"
        "  data = urllib.parse.urlencode(json.loads(pjson)).encode()\n"
        "  req = urllib.request.Request(url, data=data, method='POST')\n"
        "  with urllib.request.urlopen(req, timeout=30) as r: sys.stdout.write(r.read().decode())\n"
    )
    cmd = [
        "/usr/sbin/pct", "exec", QBIT_CTID, "--",
        "docker", "exec", "qbittorrent",
        "python3", "-c", py, method, endpoint, json.dumps(params or {}),
    ]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    if p.returncode != 0:
        raise RuntimeError(f"qbit_api {method} {endpoint} failed: {p.stderr.strip()}")
    return p.stdout


def load_json(path: Path, default):
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text())
    except Exception:
        return default


def save_json(path: Path, data):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2))
    os.replace(tmp, path)


def append_jsonl(path: Path, obj: dict):
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(obj) + "\n")


def low_space_guard():
    free = shutil.disk_usage(QUARANTINE_ROOT).free
    state = load_json(STATE_FILE, {"low_space_paused": False})
    if free < LOW_SPACE_PAUSE_BYTES and not state.get("low_space_paused"):
        log(f"LOW SPACE GUARD: {free / (1024**3):.1f} GiB free < 60 GiB; pausing active/queued torrents")
        ts = json.loads(qbit_api("GET", "torrents/info"))
        to_pause = [t["hash"] for t in ts if t["state"] in ("downloading", "queuedDL", "stalledDL", "metaDL", "forcedDL")]
        if to_pause:
            qbit_api("POST", "torrents/stop", {"hashes": "|".join(to_pause)})
        state["low_space_paused"] = True
        state["paused_hashes"] = to_pause
        save_json(STATE_FILE, state)
        notify_ntfy("Quarantine low space", f"Paused {len(to_pause)} torrents ({free/(1024**3):.1f} GiB free on tank/quarantine)", "high")
    elif free >= LOW_SPACE_RESUME_BYTES and state.get("low_space_paused"):
        hashes = state.get("paused_hashes") or []
        log(f"LOW SPACE GUARD: {free / (1024**3):.1f} GiB free >= 90 GiB; resuming {len(hashes)} torrents")
        if hashes:
            qbit_api("POST", "torrents/start", {"hashes": "|".join(hashes)})
        state["low_space_paused"] = False
        state["paused_hashes"] = []
        save_json(STATE_FILE, state)


def snapshot_path(p: Path) -> list[list]:
    if p.is_file():
        st = os.lstat(p)
        return [[p.name, st.st_size, st.st_mtime_ns]]
    snap = []
    for dp, _, fns in os.walk(p, followlinks=False):
        for fn in sorted(fns):
            fp = Path(dp) / fn
            st = os.lstat(fp)
            snap.append([str(fp.relative_to(p)), st.st_size, st.st_mtime_ns])
    snap.sort()
    return snap


def run_sandboxed_scan(host_path: Path, allowed_root: Path = QUARANTINE_ROOT) -> dict:
    cmd = [
        "/usr/bin/systemd-run",
        "--wait", "--pipe", "--quiet",
        "--uid=quarantine-scan",
        "--property=PrivateNetwork=yes",
        "--property=ProtectSystem=strict",
        "--property=ProtectHome=yes",
        "--property=NoNewPrivileges=yes",
        f"--property=ReadOnlyPaths={allowed_root}",
        "/usr/bin/python3", "/usr/local/lib/quarantine-pipeline/scan.py",
        "--allowed-root", str(allowed_root),
        str(host_path),
    ]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    out = p.stdout.strip()
    if not out:
        return {"verdict": "REJECT", "reason": f"scanner produced no output (rc={p.returncode}): {p.stderr.strip()[:200]}"}
    try:
        return json.loads(out.splitlines()[-1])
    except Exception as e:
        return {"verdict": "REJECT", "reason": f"scanner output parse error: {e}; raw={out[:200]}"}


def sha256_file(path: Path) -> tuple[int, str]:
    h = hashlib.sha256()
    total = 0
    with open(path, "rb") as f:
        while True:
            buf = f.read(4 * 1024 * 1024)
            if not buf:
                break
            total += len(buf)
            h.update(buf)
    return total, h.hexdigest()


def copy_and_verify(src: Path, dst_final: Path) -> dict:
    dst_final.parent.mkdir(parents=True, exist_ok=True)
    os.chown(dst_final.parent, MEDIA_UID, MEDIA_GID)
    dst_partial = dst_final.with_name(dst_final.name + ".partial")
    if dst_partial.exists():
        dst_partial.unlink()

    src_hasher = hashlib.sha256()
    src_bytes = 0
    try:
        with open(src, "rb") as fi, open(dst_partial, "wb") as fo:
            while True:
                buf = fi.read(4 * 1024 * 1024)
                if not buf:
                    break
                src_bytes += len(buf)
                src_hasher.update(buf)
                fo.write(buf)
            fo.flush()
            os.fsync(fo.fileno())
        os.chmod(dst_partial, 0o644)
        os.chown(dst_partial, MEDIA_UID, MEDIA_GID)

        src_sha = src_hasher.hexdigest()
        dst_bytes, dst_sha = sha256_file(dst_partial)
        if dst_bytes != src_bytes or dst_sha != src_sha:
            raise RuntimeError(f"Checksum/size mismatch for {src.name}: src=({src_bytes},{src_sha}) dst=({dst_bytes},{dst_sha})")
        return {
            "src": str(src),
            "dst_partial": str(dst_partial),
            "dst_final": str(dst_final),
            "size": src_bytes,
            "sha256": src_sha,
        }
    except Exception:
        if dst_partial.exists():
            try:
                dst_partial.unlink()
            except OSError:
                pass
        raise


def pull_verified_files(host_path: Path, category: str, scan_res: dict, delete_source: bool) -> dict:
    dest_base = CATEGORY_DEST.get(category, CATEGORY_DEST["radarr"])
    dest_base.mkdir(parents=True, exist_ok=True)
    is_single_file = host_path.is_file()
    top_name = host_path.name

    staged = []
    try:
        for af in scan_res["approved_files"]:
            src = Path(af["abspath"])
            if is_single_file:
                dst_final = dest_base / top_name
            else:
                dst_final = dest_base / top_name / af["relpath"]
                cur = dst_final.parent
                to_chown = []
                while cur != dest_base and not cur.exists():
                    to_chown.append(cur)
                    cur = cur.parent
                dst_final.parent.mkdir(parents=True, exist_ok=True)
                for d in to_chown:
                    os.chown(d, MEDIA_UID, MEDIA_GID)
                    os.chmod(d, 0o755)
            log(f"Copying + verifying: {src.name} ({af['size'] / (1024**3):.2f} GiB)")
            info = copy_and_verify(src, dst_final)
            staged.append(info)

        for info in staged:
            os.replace(info["dst_partial"], info["dst_final"])

        manifest = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source": str(host_path),
            "category": category,
            "dest_base": str(dest_base),
            "deleted_source": delete_source,
            "files": [
                {"dst": i["dst_final"], "size": i["size"], "sha256": i["sha256"]}
                for i in staged
            ],
        }
        append_jsonl(VERIFIED_LOG, manifest)

        if delete_source:
            resolved = host_path.resolve()
            resolved.relative_to(QUARANTINE_ROOT.resolve())
            if resolved.is_dir():
                shutil.rmtree(resolved)
            else:
                resolved.unlink()
            log(f"Deleted verified quarantine source: {resolved}")

        return manifest
    except Exception:
        for info in staged:
            p = Path(info["dst_partial"])
            if p.exists():
                try:
                    p.unlink()
                except OSError:
                    pass
        raise


def reject_torrent(host_path: Path, torrent_hash: str | None, name: str, scan_res: dict):
    REJECTED_DIR.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    dest = REJECTED_DIR / f"{ts}_{host_path.name}"
    shutil.move(str(host_path), str(dest))
    if torrent_hash:
        qbit_api("POST", "torrents/delete", {"hashes": torrent_hash, "deleteFiles": "false"})
    rec = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "name": name,
        "hash": torrent_hash,
        "moved_to": str(dest),
        "reason": scan_res.get("reason"),
        "rejected_files": scan_res.get("rejected_files", []),
    }
    append_jsonl(REJECTED_LOG, rec)
    log(f"REJECTED {name}: {scan_res.get('reason')} -> {dest}")
    notify_ntfy(
        f"Quarantine REJECTED: {name[:60]}",
        f"Reason: {scan_res.get('reason')}\nMoved to: {dest}",
        "high",
    )


def arr_imported_sources(ctid: int) -> set[str]:
    py = (
        "import json, urllib.request, glob, re\n"
        "cfg = glob.glob('/srv/*/config/config.xml')[0]\n"
        "x = open(cfg).read()\n"
        "key = re.search(r'<ApiKey>(.*?)</ApiKey>', x).group(1)\n"
        "port = re.search(r'<Port>(.*?)</Port>', x).group(1)\n"
        "req = urllib.request.Request(f'http://127.0.0.1:{port}/api/v3/history?pageSize=50&eventType=3', headers={'X-Api-Key': key})\n"
        "data = json.load(urllib.request.urlopen(req, timeout=20))\n"
        "out = []\n"
        "for r in data.get('records', []):\n"
        "  d = r.get('data') or {}\n"
        "  dp = d.get('droppedPath') or ''\n"
        "  ip = d.get('importedPath') or ''\n"
        "  if dp and ip: out.append((dp, ip))\n"
        "print(json.dumps(out))\n"
    )
    p = subprocess.run(["/usr/sbin/pct", "exec", str(ctid), "--", "python3", "-c", py], capture_output=True, text=True, timeout=30)
    if p.returncode != 0:
        return set()
    try:
        pairs = json.loads(p.stdout)
    except Exception:
        return set()
    imported = set()
    for dp, ip in pairs:
        if ip.startswith("/media/"):
            host_ip = MEDIA_ROOT / ip[len("/media/"):]
            if host_ip.exists():
                imported.add(dp)
    return imported


def post_import_cleanup():
    now = time.time()
    for ctid, subdir in [(int(os.environ.get("RADARR_CTID", "0")), "incoming-movies"), (int(os.environ.get("SONARR_CTID", "0")), "incoming-tv")]:
        inc_dir = MEDIA_ROOT / subdir
        if not inc_dir.exists():
            continue
        entries = list(inc_dir.iterdir())
        if not entries:
            continue
        imported_paths = arr_imported_sources(ctid)
        if not imported_paths:
            continue
        for entry in entries:
            if entry.name.endswith(".partial"):
                continue
            try:
                age = now - entry.stat().st_mtime
            except OSError:
                continue
            if age < POST_IMPORT_AGE_SECONDS:
                continue
            media_prefix = f"/media/{subdir}/{entry.name}"
            matched = any(p == media_prefix or p.startswith(media_prefix + "/") for p in imported_paths)
            if matched:
                log(f"Post-import cleanup: removing already-imported {entry}")
                if entry.is_dir():
                    shutil.rmtree(entry)
                else:
                    entry.unlink()


def run_timer_cycle():
    low_space_guard()
    ts = json.loads(qbit_api("GET", "torrents/info"))
    completed_states = {"stoppedUP", "pausedUP", "uploading", "stalledUP", "queuedUP", "forcedUP"}
    stability = load_json(STABILITY_FILE, {})
    now = time.time()
    active_hashes = set()

    for t in ts:
        if t.get("progress", 0) < 1.0 or t.get("state") not in completed_states:
            continue
        h = t["hash"]
        active_hashes.add(h)
        cp = t.get("content_path") or ""
        if not cp.startswith("/quarantine/"):
            log(f"Skipping torrent {t['name']} with non-quarantine content_path: {cp}")
            continue
        host_path = QUARANTINE_ROOT / cp[len("/quarantine/"):]
        if not host_path.exists():
            log(f"Skipping torrent {t['name']}: path missing on host ({host_path})")
            continue

        snap = snapshot_path(host_path)
        prev = stability.get(h)
        if not prev or prev.get("snap") != snap:
            stability[h] = {"first_seen": now, "snap": snap}
            log(f"Waiting for stability: {t['name']}")
            continue

        elapsed = now - prev["first_seen"]
        if elapsed < STABILITY_SECONDS:
            log(f"Stabilizing ({int(elapsed)}/{STABILITY_SECONDS}s): {t['name']}")
            continue

        log(f"Scanning completed torrent: {t['name']} ({host_path})")
        scan_res = run_sandboxed_scan(host_path, QUARANTINE_ROOT)
        if scan_res.get("verdict") != "PASS":
            reject_torrent(host_path, h, t["name"], scan_res)
            stability.pop(h, None)
            continue

        try:
            pull_verified_files(host_path, t.get("category") or "radarr", scan_res, delete_source=True)
            qbit_api("POST", "torrents/delete", {"hashes": h, "deleteFiles": "false"})
            log(f"PULLED & CLEANED: {t['name']}")
            stability.pop(h, None)
        except Exception as e:
            log(f"ERROR pulling {t['name']}: {e}")

    stability = {k: v for k, v in stability.items() if k in active_hashes}
    save_json(STABILITY_FILE, stability)

    post_import_cleanup()


def main():
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    ap = argparse.ArgumentParser()
    ap.add_argument("--import-one", help="Manually scan & pull a single host path")
    ap.add_argument("--category", default="radarr", choices=["radarr", "tv-sonarr"])
    ap.add_argument("--allowed-root", default="/tank/quarantine")
    ap.add_argument("--no-delete-source", action="store_true")
    args = ap.parse_args()

    with open(LOCK_FILE, "w") as lf:
        fcntl.flock(lf, fcntl.LOCK_EX)
        if args.import_one:
            hp = Path(args.import_one)
            ar = Path(args.allowed_root)
            log(f"Manual scan+pull: {hp} (category={args.category}, delete_source={not args.no_delete_source})")
            res = run_sandboxed_scan(hp, ar)
            log(f"Scan verdict: {res.get('verdict')} - {res.get('reason')}")
            if res.get("verdict") != "PASS":
                print(json.dumps(res, indent=2))
                sys.exit(1)
            manifest = pull_verified_files(hp, args.category, res, delete_source=(not args.no_delete_source))
            print(json.dumps(manifest, indent=2))
        else:
            run_timer_cycle()


if __name__ == "__main__":
    main()


#!/usr/bin/env python3
"""
Sandboxed quarantine media scanner.
Runs as unprivileged user 'quarantine-scan' under systemd-run with
PrivateNetwork=yes, ProtectSystem=strict, NoNewPrivileges=yes, ReadOnlyPaths.
Outputs a single JSON verdict object to stdout.
"""
import argparse
import json
import os
import stat
import subprocess
import sys
from collections import Counter
from pathlib import Path

VIDEO_EXTS = {".mkv", ".mp4", ".m4v", ".avi", ".m2ts", ".ts"}
SUBTITLE_EXTS = {".srt", ".ass", ".ssa", ".sub", ".idx", ".vtt"}
BENIGN_SIDECAR_EXTS = {
    ".nfo", ".txt", ".jpg", ".jpeg", ".png", ".sfv", ".webp",
    ".bdmv", ".clpi", ".mpls",
}

BLOCKED_EXTS = {
    ".exe", ".msi", ".msix", ".msixbundle", ".msp", ".dll", ".drv", ".ocx", ".sys",
    ".bat", ".cmd", ".com", ".scr", ".pif", ".cpl", ".lnk", ".url", ".reg", ".inf",
    ".ps1", ".ps1xml", ".ps2", ".psc1", ".psc2",
    ".vb", ".vbs", ".vbe", ".js", ".jse", ".ws", ".wsf", ".wsh",
    ".sh", ".bash", ".zsh", ".ksh", ".csh",
    ".elf", ".bin", ".dmg", ".pkg", ".run", ".appimage", ".deb", ".rpm",
    ".zip", ".zipx", ".rar", ".7z", ".tar", ".gz", ".xz", ".bz2", ".zst", ".cab",
    ".iso", ".img", ".vhd", ".vhdx", ".vmdk",
    ".jar", ".apk", ".appx", ".appxbundle", ".hta", ".chm",
    ".docm", ".dotm", ".xlsm", ".xltm", ".xll", ".xla", ".xlam", ".xlm", ".pptm",
    ".ade", ".adp", ".appref-ms", ".scf", ".application", ".gadget",
}

BLOCKED_MIME_PREFIXES = (
    "application/x-dosexec",
    "application/x-executable",
    "application/x-pie-executable",
    "application/x-sharedlib",
    "application/x-elf",
    "application/x-mach-binary",
    "application/x-msdownload",
    "application/x-ms-shortcut",
    "application/x-msi",
    "application/zip",
    "application/x-zip",
    "application/x-rar",
    "application/vnd.rar",
    "application/x-7z-compressed",
    "application/x-tar",
    "application/gzip",
    "application/x-gzip",
    "application/x-xz",
    "application/x-bzip2",
    "application/x-iso9660-image",
    "application/x-sh",
    "application/x-shellscript",
    "text/x-shellscript",
    "text/x-script.",
    "text/x-python",
    "text/x-perl",
    "text/x-php",
    "application/x-debian-package",
    "application/x-rpm",
    "application/java-archive",
    "application/vnd.android.package-archive",
    "application/x-apple-diskimage",
    "application/x-xar",
)


def run_cmd(cmd, timeout=120):
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout.strip(), p.stderr.strip()


def get_mime(path: Path) -> str:
    rc, out, err = run_cmd(["/usr/bin/file", "--brief", "--mime-type", "--no-dereference", str(path)], timeout=30)
    if rc != 0:
        raise RuntimeError(f"file(1) failed on {path}: {err}")
    return out.splitlines()[0].strip().lower()


def clam_scan(path: Path) -> tuple[bool, str]:
    # Stream up to 24 MiB (under clamd StreamMaxLength=25M) over stdin so scanning
    # works cleanly inside PrivateNetwork + ProtectSystem=strict mount namespaces
    # and never stalls on 40 GiB video streams.
    max_bytes = 24 * 1024 * 1024
    try:
        with open(path, "rb") as f:
            proc = subprocess.Popen(
                ["/usr/bin/clamdscan", "--no-summary", "-"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            remaining = max_bytes
            try:
                while remaining > 0:
                    chunk = f.read(min(1024 * 1024, remaining))
                    if not chunk:
                        break
                    proc.stdin.write(chunk)
                    remaining -= len(chunk)
            except BrokenPipeError:
                pass
            finally:
                try:
                    proc.stdin.close()
                except Exception:
                    pass
            out_b = proc.stdout.read()
            err_b = proc.stderr.read()
            proc.wait(timeout=180)
            rc = proc.returncode
            out = out_b.decode("utf-8", errors="replace").strip()
            err = err_b.decode("utf-8", errors="replace").strip()
    except Exception as e:
        return False, f"CLAMDSCAN_EXCEPTION: {e}"
    if rc == 0:
        return True, "OK"
    if rc == 1:
        return False, f"MALWARE_DETECTED: {out or err}"
    return False, f"CLAMDSCAN_ERROR(rc={rc}): {err or out}"


def ffprobe_video(path: Path) -> tuple[bool, str]:
    rc, out, err = run_cmd(
        [
            "/usr/bin/ffprobe", "-v", "error",
            "-print_format", "json",
            "-show_streams", "-show_format",
            str(path),
        ],
        timeout=60,
    )
    if rc != 0:
        return False, f"ffprobe failed (rc={rc}): {err[:200]}"
    try:
        data = json.loads(out)
    except Exception as e:
        return False, f"ffprobe invalid json: {e}"
    streams = data.get("streams") or []
    vstreams = [s for s in streams if s.get("codec_type") == "video" and s.get("codec_name")]
    if not vstreams:
        return False, "ffprobe found no valid video stream"
    dur = None
    fmt = data.get("format") or {}
    if fmt.get("duration") not in (None, "N/A"):
        try:
            dur = float(fmt["duration"])
        except ValueError:
            dur = None
    if dur is None:
        for s in vstreams:
            if s.get("duration") not in (None, "N/A"):
                try:
                    dur = float(s["duration"])
                    break
                except ValueError:
                    pass
    if dur is None or dur <= 60.0:
        return False, f"video duration too short or unknown ({dur})"
    return True, f"codec={vstreams[0].get('codec_name')} duration={dur:.1f}s"


def is_blocked_mime(mime: str) -> bool:
    for pref in BLOCKED_MIME_PREFIXES:
        if mime == pref or mime.startswith(pref):
            return True
    return False


def scan_target(target: Path, allowed_root: Path) -> dict:
    result = {
        "verdict": "REJECT",
        "reason": "",
        "target": str(target),
        "approved_files": [],
        "skipped_files": [],
        "rejected_files": [],
    }

    if ".." in target.parts:
        result["reason"] = "path traversal in target"
        return result

    if os.path.islink(target):
        result["reason"] = "target itself is a symlink"
        return result

    if not target.exists():
        result["reason"] = "target does not exist"
        return result

    real_root = allowed_root.resolve()
    real_target = target.resolve()
    try:
        real_target.relative_to(real_root)
    except ValueError:
        result["reason"] = f"target escapes allowed root {real_root}"
        return result

    files: list[tuple[Path, str, os.stat_result]] = []
    if target.is_file():
        st = os.lstat(target)
        if not stat.S_ISREG(st.st_mode):
            result["reason"] = "target is not a regular file"
            return result
        files.append((target, target.name, st))
    elif target.is_dir():
        for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
            dp = Path(dirpath)
            for name in list(dirnames) + list(filenames):
                if name in (".", "..") or ".." in Path(name).parts:
                    result["reason"] = f"path traversal entry: {name}"
                    return result
                p = dp / name
                st = os.lstat(p)
                if stat.S_ISLNK(st.st_mode):
                    result["reason"] = f"symlink detected: {p.relative_to(target)}"
                    result["rejected_files"].append({"path": str(p.relative_to(target)), "reason": "symlink"})
                    return result
                if stat.S_ISDIR(st.st_mode):
                    continue
                if not stat.S_ISREG(st.st_mode):
                    result["reason"] = f"special file detected: {p.relative_to(target)}"
                    result["rejected_files"].append({"path": str(p.relative_to(target)), "reason": "special file"})
                    return result
                rel = str(p.relative_to(target))
                try:
                    p.resolve().relative_to(real_target)
                except ValueError:
                    result["reason"] = f"file escapes target dir: {rel}"
                    return result
                files.append((p, rel, st))
    else:
        result["reason"] = "target is neither file nor directory"
        return result

    if not files:
        result["reason"] = "no files found in target"
        return result

    inode_counts = Counter((st.st_dev, st.st_ino) for _, _, st in files)
    for p, rel, st in files:
        if st.st_nlink > inode_counts[(st.st_dev, st.st_ino)]:
            result["reason"] = f"external hardlink detected (nlink={st.st_nlink}): {rel}"
            result["rejected_files"].append({"path": rel, "reason": f"external hardlink nlink={st.st_nlink}"})
            return result

    valid_video_count = 0

    for p, rel, st in files:
        ext = p.suffix.lower()

        if ext in BLOCKED_EXTS:
            result["reason"] = f"blocked extension ({ext}): {rel}"
            result["rejected_files"].append({"path": rel, "reason": f"blocked extension {ext}"})
            return result

        try:
            mime = get_mime(p)
        except Exception as e:
            result["reason"] = f"mime check error on {rel}: {e}"
            result["rejected_files"].append({"path": rel, "reason": str(e)})
            return result

        if is_blocked_mime(mime):
            result["reason"] = f"blocked mime ({mime}): {rel}"
            result["rejected_files"].append({"path": rel, "reason": f"blocked mime {mime}"})
            return result

        ok_clam, clam_msg = clam_scan(p)
        if not ok_clam:
            result["reason"] = f"clamav rejected {rel}: {clam_msg}"
            result["rejected_files"].append({"path": rel, "reason": clam_msg})
            return result

        if ext in VIDEO_EXTS:
            ok_mime = mime.startswith("video/") or (
                ext in {".m2ts", ".ts", ".mkv"} and mime in {"application/octet-stream", "application/x-matroska"}
            )
            if not ok_mime:
                result["reason"] = f"video extension {ext} has unexpected mime ({mime}): {rel}"
                result["rejected_files"].append({"path": rel, "reason": f"bad video mime {mime}"})
                return result
            ok_ff, ff_msg = ffprobe_video(p)
            if not ok_ff:
                result["reason"] = f"ffprobe rejected {rel}: {ff_msg}"
                result["rejected_files"].append({"path": rel, "reason": ff_msg})
                return result
            valid_video_count += 1
            result["approved_files"].append({
                "relpath": rel,
                "abspath": str(p),
                "size": st.st_size,
                "kind": "video",
                "mime": mime,
                "ffprobe": ff_msg,
            })
        elif ext in SUBTITLE_EXTS:
            if ext == ".sub":
                ok_sub = mime.startswith("text/") or mime in {"application/octet-stream", "video/mpeg", "application/x-subrip"}
            else:
                ok_sub = mime.startswith("text/") or mime in {"application/x-subrip", "application/octet-stream"}
            if not ok_sub:
                result["reason"] = f"subtitle {ext} has unexpected mime ({mime}): {rel}"
                result["rejected_files"].append({"path": rel, "reason": f"bad subtitle mime {mime}"})
                return result
            result["approved_files"].append({
                "relpath": rel,
                "abspath": str(p),
                "size": st.st_size,
                "kind": "subtitle",
                "mime": mime,
            })
        elif ext in BENIGN_SIDECAR_EXTS:
            result["skipped_files"].append({"relpath": rel, "size": st.st_size, "mime": mime})
        else:
            result["reason"] = f"disallowed extension ({ext or '<none>'}): {rel}"
            result["rejected_files"].append({"path": rel, "reason": f"disallowed extension {ext}"})
            return result

    if valid_video_count < 1:
        result["reason"] = "no valid allowlisted video files found"
        return result

    result["verdict"] = "PASS"
    result["reason"] = f"ok ({valid_video_count} video, {len(result['approved_files']) - valid_video_count} subtitle, {len(result['skipped_files'])} skipped sidecars)"
    return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("target", help="File or directory to scan")
    ap.add_argument("--allowed-root", default="/tank/quarantine", help="Root directory target must reside under")
    args = ap.parse_args()
    res = scan_target(Path(args.target), Path(args.allowed_root))
    print(json.dumps(res))
    sys.exit(0 if res["verdict"] == "PASS" else 1)


if __name__ == "__main__":
    main()


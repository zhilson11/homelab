# Layer 4 - Isolated Download Quarantine Pipeline

The media download path treats every downloaded file as untrusted until it has been scanned in isolation and copied with integrity verification.

## Flow

```mermaid
flowchart TB
  NET["Internet via VPN tunnel"] --> QB["qBittorrent + Gluetun (CT197)"]
  QB -- "writes to /quarantine" --> Q["tank/quarantine (exec=off, setuid=off, devices=off)"]
  Q --> STAB{"Files unchanged for 5 min?"}
  STAB -- no --> Q
  STAB -- yes --> SCAN["scan.py in systemd sandbox: unprivileged user, PrivateNetwork=yes, ProtectSystem=strict, read-only quarantine"]
  SCAN -- REJECT --> REJ["Move to .rejected, remove torrent entry, ntfy alert"]
  SCAN -- PASS --> COPY["Copy approved files as .partial to media library incoming folder"]
  COPY --> VER{"Byte size + read-back SHA-256 match?"}
  VER -- no --> FAIL["Delete .partial, keep source, log error"]
  VER -- yes --> REN["Atomic rename, append manifest to verified log"]
  REN --> DEL["Delete quarantine source, remove torrent (files already copied)"]
  REN --> IMP["Sonarr / Radarr import; post-import cleanup after 10 min"]
```

## Isolation properties

| Property | Implementation |
|---|---|
| Separate dataset | `tank/quarantine` (300 GiB quota), bind-mounted into the download container as `/quarantine` |
| No execution | `exec=off`, `setuid=off`, `devices=off` on the dataset |
| Sandboxed scanning | `scan.py` runs via `systemd-run` as the unprivileged `quarantine-scan` user with `PrivateNetwork=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `NoNewPrivileges=yes`, and the quarantine root mounted read-only |
| One-way pull | Only the trusted host-side `pull.py` moves files out of quarantine into the media library; the download container never writes to the library's incoming folders directly |
| Scheduling | `quarantine-pipeline.timer` every 2 minutes |

## Scanner checks (`scan.py`)

1. Path traversal, symlink, special-file and external-hardlink detection; target must resolve inside the allowed root.
2. Extension allow-list: video files and subtitle files are approved; known benign sidecars (e.g. `.nfo`, images) are skipped; executables, scripts, archives, disk images and macro documents are blocked.
3. MIME type check with `file --mime-type`, including blocked MIME prefixes (executables, archives, scripts).
4. **ClamAV** scan through `clamdscan`, streaming up to 24 MiB per file so it works inside the private mount namespace and does not stall on large videos.
5. **`ffprobe`** validation for video files: must contain a real video stream and be longer than 60 seconds (catches fake "video" lures).
6. At least one valid video file is required for a PASS.

Output is a single JSON verdict (`PASS`/`REJECT`) with approved, skipped and rejected file lists.

## Puller (`pull.py`)

- Polls qBittorrent for completed torrents whose content path is inside `/quarantine`.
- **Low-space guard:** pauses active downloads when free space drops below 60 GiB and resumes at 90 GiB or more.
- **Stability check:** waits until file sizes and mtimes are unchanged for 5 minutes before scanning.
- **Reject path:** moves content to `.rejected`, removes the torrent entry (without deleting files), records the reason, alerts via ntfy.
- **Pass path:** copies only approved files as `.partial`, flushes to disk, reads the destination back, and compares **byte size and SHA-256** with the source. Only then does it atomically rename, write a manifest to the verified log, delete the quarantine source, and remove the torrent entry.
- **Post-import cleanup:** removes items from the incoming folders 10 minutes after Sonarr/Radarr report them imported.
- Manual mode: `--import-one <path>` with `--category` and `--no-delete-source`.

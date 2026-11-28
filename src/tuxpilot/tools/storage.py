"""Storage diagnostics: disk usage, inodes, block devices, fstab, kernel I/O errors."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from tuxpilot.registry import tuxpilot_tool
from tuxpilot.safety import run_command, truncate_text
from tuxpilot.tools import current_config

IO_ERROR_RE = re.compile(
    r"(I/O error|Buffer I/O error|blk_update_request|critical medium error|"
    r"EXT4-fs (error|warning)|BTRFS (error|warning|critical)|XFS \(.*\): (Corruption|metadata I/O error)|"
    r"ata\d+(\.\d+)?: (failed command|exception|SError)|nvme\d+.*(timeout|I/O \d+ QID|controller is down)|"
    r"SCSI error|Medium Error|Remounting filesystem read-only|end_request: I/O error|"
    r"Unrecovered read error|UNC\b|over-temperature|squashfs error)",
    re.IGNORECASE,
)
SKIP_FSTYPES = ("squashfs", "efivarfs", "devtmpfs", "overlay", "nsfs", "fuse.portal")


def _parse_df(stdout: str, pct_key: str) -> list[dict[str, Any]]:
    rows = []
    lines = stdout.splitlines()
    if not lines:
        return rows
    header = lines[0].replace("Mounted on", "Mounted").split()
    for line in lines[1:]:
        parts = line.split()
        if len(parts) < len(header):
            continue
        # Mount point is the last column and may contain spaces.
        row = dict(zip(header[:-1], parts[: len(header) - 1], strict=False))
        row[header[-1]] = " ".join(parts[len(header) - 1 :])
        pct = row.get(pct_key, "").rstrip("%")
        row["percent"] = int(pct) if pct.isdigit() else None
        rows.append(row)
    return rows


def _dmesg_scan(cfg: Any) -> dict[str, Any]:
    restrict = Path("/proc/sys/kernel/dmesg_restrict")
    try:
        restricted = restrict.read_text().strip() == "1"
    except OSError:
        restricted = None
    res = run_command(["dmesg", "--ctime", "--nopager"], cfg=cfg, max_lines=10**6, max_bytes=4 * 1024 * 1024)
    source = "dmesg"
    denied = (res["exit_code"] not in (0, None)) and (
        "Operation not permitted" in res["stderr"] or "read kernel buffer failed" in res["stderr"]
    )
    if not res["available"] or denied or res["exit_code"] not in (0, None):
        # dmesg_restrict=1: fall back to the kernel ring buffer in the journal.
        res = run_command(["journalctl", "-k", "-b", "--no-pager", "-q", "-o", "short-iso", "-n", "5000"],
                          cfg=cfg, max_lines=10**6, max_bytes=4 * 1024 * 1024)
        source = "journalctl -k"
    matches = [line for line in res["stdout"].splitlines() if IO_ERROR_RE.search(line)]
    t = truncate_text("\n".join(matches), 8 * 1024, 60, "tail")
    out: dict[str, Any] = {
        "source": source,
        "dmesg_restrict": restricted,
        "io_error_lines": t.text,
        "io_error_count": len(matches),
        "truncated": t.truncated,
    }
    if source != "dmesg":
        out["note"] = ("dmesg was not readable (kernel.dmesg_restrict=1 or missing); used the journal instead"
                       if res["available"] and res["exit_code"] == 0 else
                       "kernel log not readable without elevated privileges")
    return out


@tuxpilot_tool(category="storage")
def check_disk_and_mounts() -> dict[str, Any]:
    """Check storage health: filesystem usage (df -hT) and inode usage (df -i)
    with >=90% flagged, block devices (lsblk -J), fstab/mount consistency
    (findmnt --verify) and kernel I/O / filesystem error messages from dmesg
    (falls back to journalctl -k if dmesg is restricted). Use for "disk full",
    read-only filesystem, boot mount failures and failing drives."""
    cfg = current_config()
    excludes = [f"-x{fs}" for fs in SKIP_FSTYPES]
    df = run_command(["df", "-hT", *excludes], cfg=cfg, max_lines=300)
    dfi = run_command(["df", "-i", *excludes], cfg=cfg, max_lines=300)
    usage = _parse_df(df["stdout"], "Use%") if df["exit_code"] in (0, 1) else []
    inodes = _parse_df(dfi["stdout"], "IUse%") if dfi["exit_code"] in (0, 1) else []
    result: dict[str, Any] = {
        "filesystems": usage,
        "nearly_full": [r for r in usage if (r.get("percent") or 0) >= 90],
        "inodes_nearly_full": [
            {"mount": r.get("Mounted"), "percent": r["percent"]} for r in inodes if (r.get("percent") or 0) >= 90
        ],
    }
    if df["exit_code"] not in (0, 1):
        result["df_error"] = df.get("error") or df["stderr"]

    lsblk = run_command(["lsblk", "-J", "-o", "NAME,SIZE,TYPE,FSTYPE,MOUNTPOINTS,RO,RM,MODEL"],
                        cfg=cfg, max_lines=10**6, max_bytes=256 * 1024)
    if lsblk["exit_code"] != 0:  # util-linux < 2.37 has no MOUNTPOINTS
        lsblk = run_command(["lsblk", "-J", "-o", "NAME,SIZE,TYPE,FSTYPE,MOUNTPOINT,RO,RM,MODEL"],
                            cfg=cfg, max_lines=10**6, max_bytes=256 * 1024)
    try:
        result["block_devices"] = json.loads(lsblk["stdout"]).get("blockdevices", [])
    except (json.JSONDecodeError, AttributeError):
        result["block_devices"] = {"error": lsblk.get("error") or lsblk["stderr"] or "lsblk failed"}

    verify = run_command(["findmnt", "--verify"], cfg=cfg, max_lines=80, max_bytes=8 * 1024)
    result["fstab_verify"] = {
        "available": verify["available"],
        "exit_code": verify["exit_code"],
        "ok": verify["exit_code"] == 0,
        "output": (verify["stdout"] + verify["stderr"]).strip(),
        "truncated": verify["truncated"],
    }
    result["kernel_io_errors"] = _dmesg_scan(cfg)
    return result

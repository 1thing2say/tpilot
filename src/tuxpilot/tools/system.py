"""System overview: distro, kernel, uptime, desktop session, CPU/RAM/swap, GPU."""

from __future__ import annotations

import os
import platform
import re
from pathlib import Path
from typing import Any

from tuxpilot.providers.base import read_os_release
from tuxpilot.registry import tuxpilot_tool
from tuxpilot.safety import run_command
from tuxpilot.tools import current_config


def _read(path: str) -> str:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _meminfo() -> dict[str, Any]:
    values: dict[str, int] = {}
    for line in _read("/proc/meminfo").splitlines():
        m = re.match(r"^(\w+):\s+(\d+)\s*kB", line)
        if m:
            values[m.group(1)] = int(m.group(2))

    def mib(key: str) -> int | None:
        return values[key] // 1024 if key in values else None

    total, avail = values.get("MemTotal"), values.get("MemAvailable")
    swap_total, swap_free = values.get("SwapTotal"), values.get("SwapFree")
    return {
        "mem_total_mib": mib("MemTotal"),
        "mem_available_mib": mib("MemAvailable"),
        "mem_used_percent": round(100 * (1 - avail / total), 1) if total and avail is not None else None,
        "swap_total_mib": mib("SwapTotal"),
        "swap_free_mib": mib("SwapFree"),
        "swap_used_percent": (
            round(100 * (1 - swap_free / swap_total), 1) if swap_total and swap_free is not None else 0.0
        ),
    }


def _uptime() -> dict[str, Any]:
    raw = _read("/proc/uptime").split()
    if not raw:
        return {"seconds": None, "human": "unknown"}
    secs = int(float(raw[0]))
    days, rem = divmod(secs, 86400)
    hours, rem = divmod(rem, 3600)
    minutes = rem // 60
    human = (f"{days}d " if days else "") + f"{hours}h {minutes}m"
    return {"seconds": secs, "human": human}


def _cpu() -> dict[str, Any]:
    model = None
    for line in _read("/proc/cpuinfo").splitlines():
        if line.lower().startswith(("model name", "hardware", "cpu model")):
            model = line.split(":", 1)[1].strip()
            break
    load = _read("/proc/loadavg").split()
    return {
        "model": model or platform.processor() or "unknown",
        "logical_cpus": os.cpu_count(),
        "loadavg_1_5_15": [float(x) for x in load[:3]] if len(load) >= 3 else None,
        "running_total_procs": load[3] if len(load) >= 4 else None,
    }


def _gpus() -> dict[str, Any]:
    cfg = current_config()
    res = run_command(["lspci", "-k"], cfg=cfg, max_lines=2000, max_bytes=256 * 1024)
    gpus: list[dict[str, Any]] = []
    if res["available"] and res["exit_code"] == 0:
        current: dict[str, Any] | None = None
        for line in res["stdout"].splitlines():
            if line and not line[0].isspace():
                current = None
                if re.search(r"\b(VGA compatible controller|3D controller|Display controller)\b", line):
                    current = {"device": line.strip(), "driver_in_use": None, "kernel_modules": None}
                    gpus.append(current)
            elif current is not None:
                stripped = line.strip()
                if stripped.startswith("Kernel driver in use:"):
                    current["driver_in_use"] = stripped.split(":", 1)[1].strip()
                elif stripped.startswith("Kernel modules:"):
                    current["kernel_modules"] = stripped.split(":", 1)[1].strip()
        return {"source": "lspci -k", "gpus": gpus}

    # Fallback without pciutils: /sys/class/drm/card*/device/driver
    for card in sorted(Path("/sys/class/drm").glob("card[0-9]")) if Path("/sys/class/drm").exists() else []:
        driver = card / "device" / "driver"
        gpus.append({
            "device": card.name,
            "driver_in_use": os.path.basename(os.readlink(driver)) if driver.is_symlink() else None,
        })
    note = res.get("error") or res.get("stderr") or None
    return {"source": "/sys/class/drm", "gpus": gpus, "note": f"lspci unavailable: {note}" if note else None}


@tuxpilot_tool(category="system")
def get_system_overview() -> dict[str, Any]:
    """Summarise this Linux machine: distro, kernel, uptime, desktop environment,
    session type (Wayland/X11), CPU, load average, RAM/swap usage and GPU/driver.
    Start here to orient yourself before deeper diagnostics."""
    osr = read_os_release()
    virt = run_command(["systemd-detect-virt"], cfg=current_config(), max_lines=5)
    return {
        "distro": {
            "pretty_name": osr.get("PRETTY_NAME"),
            "id": osr.get("ID"),
            "id_like": osr.get("ID_LIKE"),
            "version_id": osr.get("VERSION_ID"),
        },
        "kernel": platform.release(),
        "architecture": platform.machine(),
        "uptime": _uptime(),
        "desktop": os.environ.get("XDG_CURRENT_DESKTOP") or os.environ.get("DESKTOP_SESSION") or "unknown",
        "session_type": os.environ.get("XDG_SESSION_TYPE")
        or ("wayland" if os.environ.get("WAYLAND_DISPLAY") else "x11" if os.environ.get("DISPLAY") else "tty/unknown"),
        "virtualization": (virt["stdout"].strip() or "none") if virt["available"] else "unknown",
        "cpu": _cpu(),
        "memory": _meminfo(),
        "gpu": _gpus(),
        "init_is_systemd": os.path.isdir("/run/systemd/system"),
    }

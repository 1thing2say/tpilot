"""systemd diagnostics: failed units (system + user) and bounded journal reads."""

from __future__ import annotations

import os
import re
from typing import Any

from tuxpilot.registry import tuxpilot_tool
from tuxpilot.safety import run_command
from tuxpilot.tools import current_config

PRIORITIES = ("emerg", "alert", "crit", "err", "warning", "notice", "info", "debug")
_UNIT_RE = re.compile(r"^[A-Za-z0-9@_.:\\-]{1,255}$")
_SINCE_RE = re.compile(r"^[A-Za-z0-9 :.+\-]{1,64}$")
MAX_JOURNAL_LINES = 1000


def _validate_priority(priority: str) -> str:
    p = priority.strip().lower()
    parts = p.split("..")
    if 1 <= len(parts) <= 2 and all(x in PRIORITIES or (x.isdigit() and 0 <= int(x) <= 7) for x in parts):
        return p
    raise ValueError(f"invalid priority {priority!r}; use one of {', '.join(PRIORITIES)}, 0-7, or a range like 'warning..emerg'")


def _parse_units(stdout: str) -> list[dict[str, str]]:
    units = []
    for line in stdout.splitlines():
        parts = line.split(None, 4)
        if len(parts) >= 4:
            units.append({
                "unit": parts[0].lstrip("●* "),
                "load": parts[1],
                "active": parts[2],
                "sub": parts[3],
                "description": parts[4] if len(parts) > 4 else "",
            })
    return units


@tuxpilot_tool(category="systemd")
def get_failed_systemd_units() -> dict[str, Any]:
    """List failed systemd units for both the system manager and the user's
    session manager (systemctl --failed). Use read_journal_logs(unit=...) next
    to see why a unit failed."""
    cfg = current_config()
    out: dict[str, Any] = {}
    for scope, extra in (("system", []), ("user", ["--user"])):
        res = run_command(["systemctl", *extra, "--failed", "--plain", "--no-legend", "--no-pager"], cfg=cfg)
        entry: dict[str, Any] = {"available": res["available"], "exit_code": res["exit_code"]}
        if res["available"] and res["exit_code"] == 0:
            entry["failed_units"] = _parse_units(res["stdout"])
            entry["count"] = len(entry["failed_units"])
            entry["truncated"] = res["truncated"]
        else:
            entry["error"] = (res.get("error") or res["stderr"].strip() or "systemctl failed")
        out[scope] = entry
    out["systemd_running"] = os.path.isdir("/run/systemd/system")
    return out


@tuxpilot_tool(category="systemd")
def read_journal_logs(
    unit: str | None = None,
    priority: str = "err",
    lines: int = 100,
    since: str = "1 hour ago",
    user_unit: bool = False,
) -> dict[str, Any]:
    """Read recent systemd journal entries (journalctl --no-pager), newest last.

    Args:
        unit: Optional unit name, e.g. "NetworkManager.service" or "sshd".
        priority: Minimum priority: emerg, alert, crit, err, warning, notice, info,
            debug (or 0-7, or a range like "warning..emerg"). Default "err".
        lines: Max entries to return (1-1000). Output is additionally truncated
            to the configured byte/line budget, keeping the most recent lines.
        since: journalctl --since expression, e.g. "1 hour ago", "today",
            "2024-05-01 10:00". Default "1 hour ago".
        user_unit: Treat `unit` as a user-session unit (--user-unit).
    """
    cfg = current_config()
    prio = _validate_priority(priority)
    try:
        n = int(lines)
    except (TypeError, ValueError):
        raise ValueError("lines must be an integer") from None
    n = max(1, min(n, MAX_JOURNAL_LINES))
    since = (since or "").strip()
    if since and (not _SINCE_RE.match(since) or since.startswith("-")):
        raise ValueError(f"invalid since expression {since!r}")

    argv = ["journalctl", "--no-pager", "--quiet", "-o", "short-iso", "-p", prio, "-n", str(n)]
    if since:
        argv += ["--since", since]
    if unit:
        unit = unit.strip()
        if not _UNIT_RE.match(unit) or unit.startswith("-"):
            raise ValueError(f"invalid unit name {unit!r}")
        argv += ["--user-unit" if user_unit else "-u", unit]

    res = run_command(argv, cfg=cfg, mode="tail")
    result: dict[str, Any] = {
        "command": res["command"],
        "available": res["available"],
        "exit_code": res["exit_code"],
        "entries": res["stdout"],
        "truncated": res["truncated"],
        "total_lines": res["total_lines"],
    }
    if res["stderr"].strip():
        result["stderr"] = res["stderr"].strip()
    if res.get("error"):
        result["error"] = res["error"]
    if res["available"] and not res["stdout"].strip() and "not seeing messages" in res["stderr"]:
        result["hint"] = ("No access to the system journal: add the user to the "
                          "'systemd-journal' (or 'adm') group to read it.")
    return result

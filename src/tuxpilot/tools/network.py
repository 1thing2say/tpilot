"""Network stack inspection: NetworkManager, addresses, routes, DNS, firewall."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from tuxpilot.registry import tuxpilot_tool
from tuxpilot.safety import run_command, truncate_text
from tuxpilot.tools import current_config


def _summarise_addrs(raw: str) -> list[dict[str, Any]] | None:
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return None
    out = []
    for iface in data:
        out.append({
            "ifname": iface.get("ifname"),
            "state": iface.get("operstate"),
            "flags": iface.get("flags"),
            "mtu": iface.get("mtu"),
            # MAC addresses are deliberately omitted (rarely useful, identifying).
            "addresses": [
                f"{a.get('local')}/{a.get('prefixlen')}" for a in iface.get("addr_info", []) if a.get("local")
            ],
        })
    return out


def _summarise_routes(raw: str) -> list[dict[str, Any]] | None:
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return None
    keys = ("dst", "gateway", "dev", "protocol", "metric", "prefsrc", "scope")
    return [{k: r[k] for k in keys if k in r} for r in data]


def _brief(res: dict[str, Any]) -> dict[str, Any]:
    out = {"command": res["command"], "available": res["available"], "exit_code": res["exit_code"],
           "output": res["stdout"].strip(), "truncated": res["truncated"]}
    if res["stderr"].strip():
        out["stderr"] = res["stderr"].strip()
    if res.get("error"):
        out["error"] = res["error"]
    return out


@tuxpilot_tool(category="network")
def inspect_network_stack() -> dict[str, Any]:
    """Inspect networking: NetworkManager state (nmcli), interfaces and IP
    addresses (ip -j addr), routing table (ip -j route), DNS configuration
    (/etc/resolv.conf, resolvectl) and firewall state (ufw / firewalld).
    Use for "no internet", DNS failures, VPN and Wi-Fi problems."""
    cfg = current_config()
    small = {"cfg": cfg, "max_lines": 60, "max_bytes": 8 * 1024}
    result: dict[str, Any] = {}

    nm_general = run_command(["nmcli", "-t", "general", "status"], **small)
    if nm_general["available"]:
        result["networkmanager"] = {
            "general": _brief(nm_general),
            "devices": _brief(run_command(["nmcli", "-t", "-f", "DEVICE,TYPE,STATE,CONNECTION", "device", "status"], **small)),
        }
    else:
        result["networkmanager"] = {"available": False}

    addr = run_command(["ip", "-j", "addr"], cfg=cfg, max_lines=10**6, max_bytes=512 * 1024)
    result["interfaces"] = _summarise_addrs(addr["stdout"]) if addr["exit_code"] == 0 else _brief(addr)
    route = run_command(["ip", "-j", "route"], cfg=cfg, max_lines=10**6, max_bytes=512 * 1024)
    result["routes"] = _summarise_routes(route["stdout"]) if route["exit_code"] == 0 else _brief(route)
    if isinstance(result["routes"], list):
        result["default_route_present"] = any(r.get("dst") == "default" for r in result["routes"])

    resolv = Path("/etc/resolv.conf")
    try:
        content = "".join(
            line for line in resolv.read_text(errors="replace").splitlines(keepends=True)
            if line.strip() and not line.lstrip().startswith(("#", ";"))
        )
        result["resolv_conf"] = {
            "path": str(resolv),
            "symlink_target": str(resolv.resolve()) if resolv.is_symlink() else None,
            **truncate_text(content, 4096, 40).as_dict("content"),
        }
    except OSError as exc:
        result["resolv_conf"] = {"error": str(exc)}

    resolvectl = run_command(["resolvectl", "status", "--no-pager"], **small)
    result["resolvectl"] = _brief(resolvectl) if resolvectl["available"] else {"available": False}

    firewall: dict[str, Any] = {}
    ufw = run_command(["ufw", "status"], **small)
    if ufw["available"]:
        firewall["ufw"] = _brief(ufw)
        if "need to be root" in (ufw["stderr"] + ufw["stdout"]).lower():
            firewall["ufw"]["note"] = "ufw status requires root; state unknown without elevation"
    fwd = run_command(["firewall-cmd", "--state"], **small)
    if fwd["available"]:
        firewall["firewalld"] = _brief(fwd)
    if not firewall:
        firewall["note"] = "neither ufw nor firewalld is installed (nftables/iptables may still be in use)"
    result["firewall"] = firewall
    return result

"""``tuxpilot`` command-line interface.

Subcommands:
  install-mcp     install the systemd user unit and register with Claude Code (idempotent)
  uninstall-mcp   undo install-mcp
  install-polkit  optionally install the branded Polkit action (asks for your password)
  plugins         list registered tools, plugins and distro providers
  status          health check: config, socket, daemon, GTK, pkexec, Claude CLI
  history         show recent audit-log entries
  smoke-test      send a harmless LOW-risk proposal to the running UI
  config          print the effective configuration
"""

from __future__ import annotations

import argparse
import asyncio
import filecmp
import json
import os
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Sequence

from tuxpilot import __version__
from tuxpilot.config import ConfigError, default_config_path, load_config

SERVICE_NAME = "tuxpilot-ui.service"
POLICY_NAME = "org.tuxpilot.pkexec.policy"
POLKIT_ACTIONS_DIR = Path("/usr/share/polkit-1/actions")
GRAPHICAL_ENV = ("DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "DBUS_SESSION_BUS_ADDRESS")
MCP_NAME = "tuxpilot"


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #


class Reporter:
    def __init__(self) -> None:
        self.failures = 0
        self.warnings = 0

    def ok(self, msg: str) -> None:
        print(f"  [ ok ] {msg}")

    def skip(self, msg: str) -> None:
        print(f"  [skip] {msg}")

    def warn(self, msg: str) -> None:
        self.warnings += 1
        print(f"  [warn] {msg}")

    def fail(self, msg: str) -> None:
        self.failures += 1
        print(f"  [FAIL] {msg}")


def find_data_file(name: str) -> Path:
    candidates = [
        Path(__file__).resolve().parents[2] / "data" / name,  # source checkout / editable install
        Path(sys.prefix) / "share" / "tuxpilot" / name,       # wheel install (data-files)
        Path("/usr/local/share/tuxpilot") / name,
        Path("/usr/share/tuxpilot") / name,
    ]
    for c in candidates:
        if c.is_file():
            return c
    raise FileNotFoundError(f"{name} not found (looked in: {', '.join(str(c.parent) for c in candidates)})")


def venv_executable(name: str) -> Path:
    """Absolute path of a console script in *this* environment (not resolved,
    so the venv's bin/ path is preserved)."""
    candidate = Path(sys.prefix) / "bin" / name
    if candidate.exists():
        return candidate.absolute()
    found = shutil.which(name)
    if found:
        return Path(found).absolute()
    raise FileNotFoundError(f"{name} not found in {Path(sys.prefix) / 'bin'} or on PATH")


def run(argv: Sequence[str], dry_run: bool = False, check: bool = False) -> subprocess.CompletedProcess[str] | None:
    printable = " ".join(argv)
    if dry_run:
        print(f"         would run: {printable}")
        return None
    try:
        return subprocess.run(list(argv), shell=False, capture_output=True, text=True,
                              stdin=subprocess.DEVNULL, timeout=120, check=check)
    except FileNotFoundError:
        return subprocess.CompletedProcess(list(argv), 127, "", f"{argv[0]}: not found")
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(list(argv), 124, "", f"{printable}: timed out")


def _detail(proc: subprocess.CompletedProcess[str] | None) -> str:
    if proc is None:
        return ""
    text = (proc.stderr or proc.stdout or "").strip().splitlines()
    return f" ({text[-1][:200]})" if text else ""


def user_unit_dir() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME")
    return (Path(base) if base and os.path.isabs(base) else Path.home() / ".config") / "systemd" / "user"


def render_service(ui_path: Path) -> str:
    template = find_data_file(SERVICE_NAME).read_text()
    return template.replace("@TUXPILOT_UI@", str(ui_path))


# --------------------------------------------------------------------------- #
# install-mcp / uninstall-mcp
# --------------------------------------------------------------------------- #


def install_service(rep: Reporter, dry_run: bool, start: bool) -> None:
    systemctl = shutil.which("systemctl")
    env_vars = [v for v in GRAPHICAL_ENV if os.environ.get(v)]
    if systemctl is None:
        rep.warn("systemctl not found: skipping the systemd user unit (start tuxpilot-ui manually)")
        return
    if env_vars:
        proc = run(["systemctl", "--user", "import-environment", *env_vars], dry_run)
        if proc is None or proc.returncode == 0:
            rep.ok(f"imported {' '.join(env_vars)} into the systemd user manager")
        else:
            rep.warn(f"systemctl --user import-environment failed{_detail(proc)}")
    else:
        rep.skip("no graphical session variables set (DISPLAY/WAYLAND_DISPLAY/...); not importing")

    ui = venv_executable("tuxpilot-ui")
    unit = render_service(ui)
    dest = user_unit_dir() / SERVICE_NAME
    changed = not dest.exists() or dest.read_text() != unit
    if dry_run:
        print(f"         would write {dest} ({'changed' if changed else 'unchanged'})")
    elif changed:
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_suffix(".tmp")
        tmp.write_text(unit)
        os.replace(tmp, dest)
        rep.ok(f"installed {dest}")
    else:
        rep.skip(f"{dest} already up to date")

    for argv, label in (
        (["systemctl", "--user", "daemon-reload"], "reloaded systemd user manager"),
        (["systemctl", "--user", "enable", SERVICE_NAME], f"enabled {SERVICE_NAME}"),
    ):
        proc = run(argv, dry_run)
        if proc is None or proc.returncode == 0:
            rep.ok(label)
        else:
            rep.warn(f"{' '.join(argv)} failed{_detail(proc)}")
    if start:
        verb = "restart" if changed else "start"
        proc = run(["systemctl", "--user", verb, SERVICE_NAME], dry_run)
        if proc is None or proc.returncode == 0:
            rep.ok(f"{verb}ed {SERVICE_NAME}")
        else:
            rep.warn(f"could not {verb} {SERVICE_NAME}{_detail(proc)} - is a graphical session running?")


def register_claude(rep: Reporter, claude: str, dry_run: bool, scope: str = "user") -> None:
    if shutil.which(claude) is None:
        rep.fail(f"'{claude}' CLI not found; install Claude Code or pass --claude-bin")
        return
    mcp_bin = venv_executable("tuxpilot-mcp")
    proc = run([claude, "mcp", "remove", MCP_NAME, "-s", scope], dry_run)
    if proc is None or proc.returncode == 0:
        rep.ok(f"removed previous '{MCP_NAME}' registration (scope {scope})")
    else:
        rep.skip(f"no previous '{MCP_NAME}' registration to remove")
    proc = run([claude, "mcp", "add", "--scope", scope, MCP_NAME, "--", str(mcp_bin)], dry_run)
    if proc is None or proc.returncode == 0:
        rep.ok(f"registered MCP server '{MCP_NAME}' -> {mcp_bin}")
    else:
        rep.fail(f"claude mcp add failed{_detail(proc)}")


def cmd_install_mcp(args: argparse.Namespace) -> int:
    print(f"TuxPilot {__version__}: installing (idempotent){' [dry run]' if args.dry_run else ''}")
    rep = Reporter()
    if not args.no_service:
        install_service(rep, args.dry_run, start=not args.no_start)
    if not args.no_claude:
        register_claude(rep, args.claude_bin, args.dry_run, args.scope)
    print(f"done: {rep.failures} failure(s), {rep.warnings} warning(s)")
    return 1 if rep.failures else 0


def cmd_uninstall_mcp(args: argparse.Namespace) -> int:
    rep = Reporter()
    if shutil.which(args.claude_bin):
        proc = run([args.claude_bin, "mcp", "remove", MCP_NAME, "-s", args.scope], args.dry_run)
        (rep.ok if proc is None or proc.returncode == 0 else rep.skip)(f"claude mcp remove {MCP_NAME}")
    if shutil.which("systemctl"):
        run(["systemctl", "--user", "disable", "--now", SERVICE_NAME], args.dry_run)
        rep.ok(f"disabled {SERVICE_NAME}")
    dest = user_unit_dir() / SERVICE_NAME
    if dest.exists():
        if not args.dry_run:
            dest.unlink()
        rep.ok(f"removed {dest}")
    return 0


# --------------------------------------------------------------------------- #
# install-polkit
# --------------------------------------------------------------------------- #


UNSAFE_POLKIT_VALUES = ("yes", "auth_admin_keep", "auth_self_keep", "auth_self")


def validate_policy(path: Path) -> list[str]:
    """Return a list of problems; empty means the policy is safe to install."""
    problems = []
    try:
        tree = ET.parse(path)
    except ET.ParseError as exc:
        return [f"invalid XML: {exc}"]
    actions = tree.getroot().findall("action")
    if not actions:
        problems.append("no <action> elements")
    for action in actions:
        aid = action.get("id", "?")
        defaults = action.find("defaults")
        if defaults is None:
            problems.append(f"{aid}: missing <defaults>")
            continue
        for key in ("allow_any", "allow_inactive", "allow_active"):
            el = defaults.find(key)
            value = (el.text or "").strip() if el is not None else ""
            if value in UNSAFE_POLKIT_VALUES:
                problems.append(f"{aid}: {key}={value} is unsafe (must be auth_admin or no)")
            elif value not in ("auth_admin", "no"):
                problems.append(f"{aid}: {key} must be auth_admin or no, got {value!r}")
    return problems


def cmd_install_polkit(args: argparse.Namespace) -> int:
    src = find_data_file(POLICY_NAME)
    problems = validate_policy(src)
    if problems:
        print("refusing to install an unsafe policy:\n  " + "\n  ".join(problems), file=sys.stderr)
        return 1
    dest = POLKIT_ACTIONS_DIR / POLICY_NAME
    if dest.exists() and filecmp.cmp(src, dest, shallow=False):
        print(f"{dest} is already installed and up to date")
        return 0
    argv = ["install", "-D", "-m", "0644", str(src), str(dest)]
    if os.geteuid() != 0:
        argv = ["pkexec", *argv]
    print(f"installing {src} -> {dest}")
    proc = run(argv, args.dry_run)
    if proc is not None and proc.returncode != 0:
        print(f"failed{_detail(proc)}", file=sys.stderr)
        return 1
    return 0


# --------------------------------------------------------------------------- #
# plugins / status / history / smoke-test / config
# --------------------------------------------------------------------------- #


def cmd_plugins(args: argparse.Namespace) -> int:
    from tuxpilot.providers import detect_provider, registered_providers
    from tuxpilot.registry import build_registry

    reg = build_registry()
    data = {
        "tools": [{"name": t.name, "category": t.category, "source": t.source, "read_only": t.read_only}
                  for t in reg.tools()] + [{"name": "propose_remediation", "category": "remediation",
                                            "source": "builtin", "read_only": False}],
        "plugins": [{"name": p.name, "entry_point": p.value, "distribution": p.distribution,
                     "status": p.status, "error": p.error, "tools": p.tools} for p in reg.plugins],
        "providers": [{"name": c.name, "ids": list(c.ids), "package_manager": c.package_manager}
                      for c in registered_providers()],
        "active_provider": detect_provider().name,
    }
    if args.json:
        print(json.dumps(data, indent=2))
        return 0
    print("Tools:")
    for t in data["tools"]:
        print(f"  {t['name']:<28} {t['category']:<12} {t['source']}{'' if t['read_only'] else '  (requires approval)'}")
    print("\nPlugins (entry point group 'tuxpilot.plugins'):")
    if not data["plugins"]:
        print("  (none installed)")
    for p in data["plugins"]:
        line = f"  {p['name']:<20} {p['status']:<7} {p['entry_point']}"
        if p["error"]:
            line += f"  ERROR: {p['error']}"
        elif p["tools"]:
            line += f"  tools: {', '.join(p['tools'])}"
        print(line)
    print("\nDistro providers:")
    for p in data["providers"]:
        marker = "*" if p["name"] == data["active_provider"] else " "
        print(f" {marker} {p['name']:<10} {p['package_manager']:<12} {', '.join(p['ids'])}")
    if data["active_provider"] == "generic":
        print(" * generic    (fallback: no specific provider matched /etc/os-release)")
    return 0


async def _ping(socket_path: Path) -> dict:
    from tuxpilot.protocol import decode_message, encode_message, verify_peer, verify_socket_file

    verify_socket_file(socket_path)
    reader, writer = await asyncio.wait_for(asyncio.open_unix_connection(str(socket_path)), 3)
    try:
        verify_peer(writer.get_extra_info("socket"))
        writer.write(encode_message("ping"))
        await writer.drain()
        return decode_message(await asyncio.wait_for(reader.readline(), 3))
    finally:
        writer.close()


def cmd_status(args: argparse.Namespace) -> int:
    from tuxpilot.protocol import default_audit_path, default_socket_path

    rep = Reporter()
    print(f"TuxPilot {__version__} status")
    cfg_path = default_config_path()
    try:
        cfg = load_config()
        rep.ok(f"config: {cfg_path}" + ("" if cfg_path.exists() else " (not present, using defaults)"))
    except ConfigError as exc:
        rep.fail(f"config: {exc}")
        return 1
    sock = default_socket_path(cfg.socket_path)
    try:
        pong = asyncio.run(_ping(sock))
        rep.ok(f"daemon reachable at {sock} (version {pong.get('daemon_version')}, {pong.get('pending')} pending)")
        mode = oct(os.lstat(sock).st_mode & 0o777)
        (rep.ok if mode == "0o600" else rep.fail)(f"socket permissions {mode}")
    except FileNotFoundError:
        rep.warn(f"daemon not running (no socket at {sock}); start it with `systemctl --user start tuxpilot-ui`")
    except Exception as exc:
        rep.fail(f"daemon check failed: {type(exc).__name__}: {exc}")
    try:
        import gi

        gi.require_version("Gtk", "4.0")
        gi.require_version("Adw", "1")
        from gi.repository import Adw, Gtk  # noqa: F401

        rep.ok(f"GTK {Gtk.get_major_version()}.{Gtk.get_minor_version()} + "
               f"Libadwaita {Adw.get_major_version()}.{Adw.get_minor_version()}")
    except (ImportError, ValueError) as exc:
        rep.fail(f"GTK4/Libadwaita bindings unavailable: {exc}")
    (rep.ok if shutil.which("pkexec") else rep.warn)("pkexec " + ("found" if shutil.which("pkexec") else "missing: root commands cannot run"))
    policy = POLKIT_ACTIONS_DIR / POLICY_NAME
    (rep.ok if policy.exists() else rep.skip)(f"branded polkit policy {'installed' if policy.exists() else 'not installed (optional)'}")
    rep.ok(f"audit log: {default_audit_path()}")
    if shutil.which("claude"):
        proc = run(["claude", "mcp", "get", MCP_NAME])
        if proc is not None and proc.returncode == 0:
            rep.ok("registered with Claude Code (claude mcp get tuxpilot)")
        else:
            rep.warn("not registered with Claude Code; run `tuxpilot install-mcp`")
    else:
        rep.skip("claude CLI not found")
    return 1 if rep.failures else 0


def cmd_history(args: argparse.Namespace) -> int:
    from tuxpilot.protocol import AuditLog

    cfg = load_config()
    log = AuditLog(max_bytes=cfg.audit_max_bytes, retention_days=cfg.audit_retention_days)
    entries = log.recent(args.limit)
    if args.json:
        print(json.dumps(entries, indent=2))
        return 0
    if not entries:
        print(f"no audit entries in {log.path}")
    for e in entries:
        extra = ""
        if e.get("event") == "executed":
            extra = f" exit={e.get('exit_code')}"
        elif e.get("commands"):
            extra = " $ " + " ; ".join(e["commands"])[:120]
        if e.get("feedback"):
            extra += f" feedback={e['feedback']!r}"
        print(f"{e.get('ts', '?')}  {e.get('event', '?'):<10} {str(e.get('request_id', ''))[:8]}{extra}")
    return 0


def cmd_smoke_test(args: argparse.Namespace) -> int:
    from tuxpilot.mcp_server import send_proposal
    from tuxpilot.protocol import RemediationRequest, default_socket_path

    cfg = load_config()
    req = RemediationRequest(
        diagnosis="TuxPilot smoke test: this harmless command only prints a message. "
                  "Approve it to verify execution, or reject/close to verify the rejection path.",
        commands=[args.command],
        risk_level="LOW",
        requires_root=False,
        rollback_plan="Nothing to roll back: the command only prints text.",
        client=f"tuxpilot smoke-test pid={os.getpid()}",
    )
    print(f"sent request {req.request_id}; waiting for your decision in the TuxPilot window...", file=sys.stderr)
    result = asyncio.run(send_proposal(req, default_socket_path(cfg.socket_path),
                                       timeout=cfg.approval_timeout_sec + cfg.execution_timeout_sec + 30))
    print(json.dumps(result.to_dict(), indent=2))
    return 0 if result.status in ("approved", "rejected") else 1


def cmd_config(args: argparse.Namespace) -> int:
    try:
        cfg = load_config()
    except ConfigError as exc:
        print(f"invalid config: {exc}", file=sys.stderr)
        return 1
    print(f"# effective configuration (source: {default_config_path()})")
    print(json.dumps(cfg.to_dict(), indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="tuxpilot", description="TuxPilot: Linux AI sysadmin assistant")
    parser.add_argument("--version", action="version", version=f"tuxpilot {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("install-mcp", help="install the systemd user unit and register with Claude Code")
    p.add_argument("--claude-bin", default="claude")
    p.add_argument("--scope", default="user", choices=["user", "local", "project"])
    p.add_argument("--no-service", action="store_true", help="skip the systemd user unit")
    p.add_argument("--no-start", action="store_true", help="install/enable the unit but do not start it")
    p.add_argument("--no-claude", action="store_true", help="skip Claude Code registration")
    p.add_argument("--dry-run", action="store_true")
    p.set_defaults(func=cmd_install_mcp)

    p = sub.add_parser("uninstall-mcp", help="remove the systemd unit and Claude Code registration")
    p.add_argument("--claude-bin", default="claude")
    p.add_argument("--scope", default="user", choices=["user", "local", "project"])
    p.add_argument("--dry-run", action="store_true")
    p.set_defaults(func=cmd_uninstall_mcp)

    p = sub.add_parser("install-polkit", help="install the optional branded Polkit action")
    p.add_argument("--dry-run", action="store_true")
    p.set_defaults(func=cmd_install_polkit)

    p = sub.add_parser("plugins", help="list tools, plugins and distro providers")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_plugins)

    p = sub.add_parser("status", help="check the installation")
    p.set_defaults(func=cmd_status)

    p = sub.add_parser("history", help="show recent audit-log entries")
    p.add_argument("-n", "--limit", type=int, default=30)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_history)

    p = sub.add_parser("smoke-test", help="send a harmless proposal to the running UI")
    p.add_argument("--command", default='echo "TuxPilot smoke test OK"')
    p.set_defaults(func=cmd_smoke_test)

    p = sub.add_parser("config", help="print the effective configuration")
    p.set_defaults(func=cmd_config)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args) or 0)
    except ConfigError as exc:
        print(f"tuxpilot: invalid configuration: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())

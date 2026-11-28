# TuxPilot

**A distro-agnostic Linux AI sysadmin and troubleshooting assistant with human approval gated by Polkit.**

TuxPilot connects an LLM (Claude Code, or any [Model Context Protocol](https://modelcontextprotocol.io)
client, local or cloud) to your Linux machine. The model gets **read-only diagnostics**. Any fix
it wants to make is shown to **you** in a native GTK4/Libadwaita dialog, where you can read it,
edit the commands, and approve or reject them. Nothing runs without your click. Root commands
also need your password, through Polkit.

<p align="center">
  <img src="docs/images/review-queue.png" width="49%" alt="Review queue: the assistant rated a NetworkManager restart LOW; TuxPilot rates it HIGH and requires root">
  <img src="docs/images/approved-output.png" width="49%" alt="Approved command with live terminal output">
</p>

*Left: three proposals arrived at once. The assistant rated a NetworkManager restart LOW, but
TuxPilot's own analysis rates it **HIGH** and marks it **ROOT REQUIRED**. Right: an approved
command with live output.*

---

## Contents

- [How it works](#how-it-works)
- [Security model](#security-model)
- [Installation](#installation)
- [Usage](#usage)
- [Built-in tools](#built-in-tools)
- [Configuration](#configuration)
- [Writing plugins](#writing-plugins)
- [Architecture notes](#architecture-notes)
- [Troubleshooting](#troubleshooting)
- [Development](#development)

## How it works

```mermaid
flowchart LR
    LLM["LLM client<br/>(Claude Code, ...)"] -- "MCP / stdio" --> MCP["tuxpilot-mcp<br/>FastMCP server"]
    MCP -- "read-only<br/>subprocess (shell=False)" --> OS[(Linux system)]
    MCP -- "propose_remediation<br/>NDJSON v1 over Unix socket (0600)<br/>SO_PEERCRED uid check" --> D["tuxpilot-ui daemon<br/>(asyncio thread)"]
    D -- "GLib.idle_add" --> UI["GTK4 / Libadwaita<br/>review window (main thread)"]
    UI -- "Approve" --> RUN["set -e runner<br/>/bin/sh -c or pkexec"]
    RUN --> OS
    D -- "every decision" --> AUDIT[("~/.local/share/tuxpilot/audit.jsonl")]
```

```text
 LLM ──MCP/stdio──► tuxpilot-mcp ──read-only──► system
                        │
                        └─propose_remediation─► $XDG_RUNTIME_DIR/tuxpilot.sock (0600, peer-uid checked)
                                                   │
                                     tuxpilot-ui (GTK4) ─ you: inspect / edit / approve / reject
                                                   │
                                     /bin/sh -c "set -e ..."  or  pkexec /usr/bin/env PATH=... /bin/sh -c ...
```

1. **`tuxpilot-mcp`** is a stdio MCP server (official `mcp` SDK, `FastMCP`). It exposes the
   diagnostic tools plus `propose_remediation`. It **never executes** a proposal itself.
2. `propose_remediation` sends a versioned JSON message over a private Unix socket and waits.
3. **`tuxpilot-ui`** runs in the background as a systemd user service. It shows a desktop
   notification and opens the review window: the risk badge (computed by TuxPilot, not taken from
   the model), a ROOT REQUIRED pill, the diagnosis, an **editable** command buffer, the rollback
   plan, and Approve/Reject buttons. Several proposals queue up ("Request 1 of 3 · 3 pending");
   they never overwrite each other.
4. Approved commands run with `set -e`. If root is needed they run via `pkexec`, which asks for
   your password. Output streams live into the window and goes back to the model, truncated to
   fit its context window.
5. Every proposal, decision and execution is written to an audit log, which you can browse in
   the **History** tab or with `tuxpilot history`.

## Security model

TuxPilot gives an AI model a way to change your system, so its safety design is the point of the
project. The layers are listed below.

| Layer | What it does |
|---|---|
| **Human approval** | The real security boundary. Nothing executes until you click *Approve & Run*. Closing the window rejects the request. An unanswered request expires after `approval_timeout_sec` (300 s by default). |
| **Independent risk assessment** | `safety.py` classifies every command itself. The badge shows the **higher** of its rating and the model's, and root is required if *either* says so. A model can't downgrade `reboot` to LOW. Your edits are re-assessed live as you type. |
| **Hard blocklist** | Unambiguous catastrophes are refused even if you click Approve: `rm -rf /` (and its variants for `~`, `/etc`, `/usr`, ...), `mkfs`/`wipefs` on disks, `dd of=/dev/sdX`, fork bombs, `curl … \| sh`, base64-to-shell, recursive `chmod`/`chown` on system paths, SysRq, `kill -9 1`, and overwriting `/etc/passwd`. Your `extra_blocked_patterns` add to this list. |
| **Polkit, `auth_admin` only** | Root commands go through `pkexec`. The optional branded policy uses `auth_admin` for every case, so **the password is asked every time**. Never `yes`, never `auth_admin_keep` (a cached grant that any same-user process could reuse). Tests and `install-polkit` both refuse a policy that weakens this. |
| **Private IPC** | The socket is created 0600 (born that way via umask) inside `$XDG_RUNTIME_DIR` or a private `/tmp/tuxpilot-$UID/` directory (0700, owner-checked, symlinks refused). **Both** sides check `SO_PEERCRED`: the daemon only serves your uid, and the MCP server only talks to a daemon running as your uid. That blocks another local user from planting a fake daemon to capture proposals or forge approvals. |
| **Read-path policy** | `read_config_file` resolves symlinks, then requires the target to be inside `allowed_read_paths` (default `/etc/`, `/var/log/`, `~/.config/`). Secrets are always refused: shadow files, SSH host and user keys, `~/.ssh`, `~/.gnupg`, keyrings, `.env`, `*.pem`/`*.key`, and token stores in `~/.config` (gh, gcloud, rclone, browsers, VS Code, password managers, ...). Obvious `password = …` values and `user:pass@` URLs are redacted. |
| **Output guardrails** | Every tool and command result is capped (32 KB / 200 lines by default) with `truncated` / `total_lines` metadata, so logs can't flood the model's context. |
| **No shell for diagnostics** | Diagnostics use `subprocess.run([...], shell=False, stdin=DEVNULL)`. Arguments are validated (unit names, priorities, `--since`) so the model can't inject options. |
| **Anti-misclick** | *Approve* stays inactive for about 1 s whenever the displayed request changes, and the view never switches requests under your cursor while you're reviewing one. |

**What TuxPilot does *not* protect against:**

- **Malware already running as your user.** It could talk to the socket, but it could just as
  easily run commands directly. TuxPilot defends against the *model*, not against a compromised
  account.
- **Clever evasion of the classifier.** Pattern matching on shell text can be bypassed. The
  blocklist is defence in depth; **read what you approve**.
- **Data sent to your LLM provider.** Diagnostics (logs, IP addresses, config files) reach the
  model. Use a local model if that matters to you. Redaction is best-effort.

## Installation

TuxPilot needs **Python 3.11+**, plus GTK4, Libadwaita and PyGObject **from your distribution**.
The virtual environment must be created with `--system-site-packages` so the distro's `gi`
bindings are importable without compiling C extensions.

### 1. System packages

```bash
# Debian / Ubuntu / Linux Mint / Pop!_OS
sudo apt install python3-venv python3-gi gir1.2-gtk-4.0 gir1.2-adw-1 policykit-1
```

```bash
# Fedora / RHEL family
sudo dnf install python3-gobject gtk4 libadwaita polkit
```

```bash
# Arch / EndeavourOS / Manjaro
sudo pacman -S python-gobject gtk4 libadwaita polkit
```

```bash
# openSUSE
sudo zypper install python3-gobject python3-gobject-Gdk typelib-1_0-Gtk-4_0 typelib-1_0-Adw-1 polkit
```

> **Important:** use the **same Python the distro's PyGObject was built for** (usually
> `/usr/bin/python3`). A newer Python from pyenv/deadsnakes won't see the system `gi` module.

### 2. TuxPilot

```bash
git clone https://github.com/1thing2say/tpilot.git tuxpilot
```

```bash
cd tuxpilot
```

```bash
/usr/bin/python3 -m venv --system-site-packages .venv
```

```bash
.venv/bin/pip install -e ".[dev]"
```

```bash
.venv/bin/python -c "import gi; gi.require_version('Gtk','4.0'); gi.require_version('Adw','1'); from gi.repository import Gtk, Adw; print('GTK4+Adw OK')"
```

### 3. Register with Claude Code and start the daemon

```bash
.venv/bin/tuxpilot install-mcp
```

This command is **idempotent**, so run it as often as you like. It:

1. imports `DISPLAY WAYLAND_DISPLAY XAUTHORITY DBUS_SESSION_BUS_ADDRESS` into the systemd user manager,
2. installs `~/.config/systemd/user/tuxpilot-ui.service`, then enables and starts it,
3. runs `claude mcp remove tuxpilot -s user` (ignored if absent), then
4. runs `claude mcp add --scope user tuxpilot -- <venv>/bin/tuxpilot-mcp`.

Flags: `--no-service`, `--no-start`, `--no-claude`, `--claude-bin PATH`, `--scope`, `--dry-run`.
To undo, run `tuxpilot uninstall-mcp`.

### 4. Optional: branded Polkit prompt

```bash
.venv/bin/tuxpilot install-polkit
```

This installs `data/org.tuxpilot.pkexec.policy`, so the password dialog says *"…the commands you
approved in TuxPilot…"* instead of the generic pkexec text. It asks for your password once to
copy the file. Polkit matches actions by program path (`/usr/bin/env`), so the same message
appears for any other software that runs `pkexec /usr/bin/env`. The authorization level is never
weaker than stock.

### 5. Verify

```bash
.venv/bin/tuxpilot status
```

```bash
.venv/bin/tuxpilot smoke-test
```

`smoke-test` sends a harmless LOW-risk proposal (`echo "TuxPilot smoke test OK"`). Approve it in
the window and you should get `"exit_code": 0` back. Reject it or close the window to check the
rejection path.

## Usage

Ask Claude Code something like *"My Wi-Fi stopped working after suspend, can you figure out
why?"*. The model typically calls `get_system_overview`, then `inspect_network_stack`, then
`read_journal_logs(unit="NetworkManager")`, and eventually `propose_remediation`, which pops up
the TuxPilot window.

**Other MCP clients** (Claude Desktop, Cursor, Zed, local-model front ends, ...) can use the
standard stdio config:

```json
{
  "mcpServers": {
    "tuxpilot": { "command": "/absolute/path/to/tuxpilot/.venv/bin/tuxpilot-mcp" }
  }
}
```

`propose_remediation` blocks until you decide. If your client has a short tool timeout, raise it
(for Claude Code, set `MCP_TOOL_TIMEOUT` in milliseconds) or lower `approval_timeout_sec`.

**What the model gets back:**

| `status` | Meaning |
|---|---|
| `approved` | Executed. Includes `exit_code`, `stdout`, `stderr` (tail-truncated), `executed_commands`, `edited`, `elevated`. |
| `rejected` | You said no. Includes your optional `feedback` text. |
| `timeout` | No decision in time. Nothing ran. |
| `cancelled` | The client disconnected or the daemon stopped. |
| `blocked` | Refused by the safety policy before reaching you. |
| `daemon_unavailable` | `tuxpilot-ui` isn't running. The message tells the model how to ask you to start it. |

### CLI

| Command | Purpose |
|---|---|
| `tuxpilot install-mcp` / `uninstall-mcp` | Set up or remove the service and the Claude Code registration. |
| `tuxpilot install-polkit` | Install the optional branded Polkit action. |
| `tuxpilot status` | Check config, socket permissions, daemon, GTK, pkexec and Claude registration. |
| `tuxpilot plugins [--json]` | List tools, plugins and distro providers (`*` marks the active one). |
| `tuxpilot history [-n N] [--json]` | Print the audit log. |
| `tuxpilot smoke-test` | Send a harmless test proposal. |
| `tuxpilot config` | Print the effective configuration. |

`tuxpilot-cli` is an alias of `tuxpilot`.

## Built-in tools

All tools are read-only and return bounded JSON.

| Tool | What it inspects |
|---|---|
| `get_system_overview` | Distro (`/etc/os-release`), kernel, uptime, desktop and session type (Wayland/X11), virtualization, CPU and load, RAM and swap, GPU and driver (`lspci -k`, falling back to `/sys/class/drm`). |
| `get_failed_systemd_units` | `systemctl --failed` for both the system and the `--user` manager. |
| `read_journal_logs(unit, priority, lines, since, user_unit)` | `journalctl --no-pager` with validated arguments. Tail-truncated so the newest entries survive. |
| `inspect_network_stack` | `nmcli`, `ip -j addr` / `ip -j route` (summarised, MAC addresses dropped), `/etc/resolv.conf`, `resolvectl`, `ufw` / `firewalld` state. |
| `check_disk_and_mounts` | `df -hT` and `df -i` (≥ 90 % flagged), `lsblk -J`, `findmnt --verify`, and a kernel I/O-error scan of `dmesg`, falling back to `journalctl -k` when `kernel.dmesg_restrict=1`. |
| `check_package_health` | The active distro provider: `dpkg --audit` / `apt-get -s check` / holds, `dnf -C check` / history, `pacman -Dk` / stale `db.lck`, `zypper verify --dry-run`, plus lock files and running package managers. Never refreshes metadata or takes a lock. |
| `read_config_file(path)` | Safe text-file reader (see [Security model](#security-model)). |
| `propose_remediation(...)` | The only tool that can lead to a change, and only after your approval. |

## Configuration

Copy [`data/config.example.toml`](data/config.example.toml) to `~/.config/tuxpilot/config.toml`.
Every key is optional, and user settings can only **add** restrictions.

```toml
max_output_bytes = 32768          # per-result cap for the LLM
max_output_lines = 200
approval_timeout_sec = 300        # pending proposals expire after this
execution_timeout_sec = 900       # approved scripts are killed after this
extra_blocked_patterns = ['\bsnap\s+remove\b']
allowed_read_paths = ["/etc/", "/var/log/", "~/.config/"]
extra_blocked_read_paths = ["~/.config/my-secret-app/"]
redact_secrets = true
audit_retention_days = 30         # rotated audit logs older than this are deleted
audit_max_bytes = 5242880         # rotate audit.jsonl at this size
socket_path = ""                  # default: $XDG_RUNTIME_DIR/tuxpilot.sock
```

An invalid file (bad TOML, wrong types, bad regexes) is rejected with a clear error instead of
being half-applied. Set `TUXPILOT_CONFIG` to use another file and `TUXPILOT_SOCKET` to override
the socket path.

## Writing plugins

Plugins are ordinary Python packages that register an entry point in the `tuxpilot.plugins`
group. No core files need to change.

```toml
# pyproject.toml of tuxpilot-docker
[project]
name = "tuxpilot-docker"
dependencies = ["tuxpilot"]

[project.entry-points."tuxpilot.plugins"]
docker = "tuxpilot_docker.tools"
```

```python
# tuxpilot_docker/tools.py
from tuxpilot.registry import tuxpilot_tool
from tuxpilot.safety import run_command
from tuxpilot.tools import current_config


@tuxpilot_tool(category="docker")
def docker_container_health() -> dict:
    """List containers with their state and restart counts (docker ps -a)."""
    return run_command(
        ["docker", "ps", "-a", "--format", "{{.Names}}\t{{.Status}}"],
        cfg=current_config(),
    )
```

Run `pip install tuxpilot-docker` into the same venv and restart your MCP client. The new tool
appears in `tuxpilot plugins`. A plugin that fails to import, or that tries to take over a
built-in tool name, is reported and skipped, and never breaks the server. Plugins can also add
distro providers with `@register_provider`. See [CONTRIBUTING.md](CONTRIBUTING.md) for the full
guide.

## Architecture notes

```text
src/tuxpilot/
├── config.py        TOML loader (tomllib), strict validation, XDG paths
├── safety.py        risk classifier, blocklist, read-path policy, redaction, truncation, run_command
├── protocol.py      NDJSON v1 schemas, RequestTracker (UUID → Future), socket helpers, AuditLog
├── registry.py      @tuxpilot_tool, built-in auto-discovery, entry-point plugin loader, MCP binding
├── providers/       DistroProvider ABC + Debian/Fedora/Arch/SUSE + generic fallback
├── tools/           system, systemd, network, storage, packages, files
├── mcp_server.py    FastMCP stdio server + propose_remediation IPC client
├── daemon.py        asyncio Unix-socket server (own thread) + set -e runner
├── ui_gtk.py        Adw.Application (main thread) + queued review window + history
└── cli.py           install-mcp, install-polkit, status, plugins, history, smoke-test
```

**Threading model (GTK + asyncio):** `Adw.Application` owns the main thread and is kept alive
with `app.hold()`. The asyncio socket server runs its own event loop in a dedicated
`threading.Thread`. No GLib asyncio event-loop policy is used, since that API is deprecated in
Python 3.14. Every UI update is marshalled with `GLib.idle_add()`. Approved scripts run in
per-request worker threads that stream output back through `idle_add`.

**Concurrency:** each proposal carries a UUID4 `request_id` tracked in a thread-safe
`dict[str, concurrent.futures.Future]`. Resolution is first-wins and atomic: a timeout, a
rejection and an approval can race, but exactly one outcome happens. A request that is already
executing can't be rejected or timed out. If an MCP client disconnects (or the model's tool call
is cancelled) its pending proposals are withdrawn from the UI.

**IPC protocol v1:** one JSON object per line, at most 1 MiB, each carrying
`"protocol_version": 1`. Message types are `propose`, `cancel` and `ping` from the client, and
`ack`, `result`, `pong` and `error` from the daemon. Fields the daemon computes (`assessed_risk`,
`sudo_stripped`) are never accepted from clients.

**Execution:** commands are joined as `"set -e\n" + "\n".join(commands)` and run as
`["/bin/sh", "-c", script]`, or as
`["pkexec", "/usr/bin/env", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "/bin/sh", "-c", script]`,
always with `shell=False`. A leading `sudo` from the model is stripped (and root is forced), with
a note telling you so.

**Logging:** `tuxpilot-mcp` logs **only to stderr**, because stdout carries the MCP JSON-RPC
stream. All child processes get `stdin=/dev/null`.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `pkexec exited with 127` / no password dialog | Your session has no Polkit **authentication agent**. GNOME, KDE, XFCE, Cinnamon and MATE ship one. On Hyprland/Sway/i3, start one, e.g. `hyprpolkitagent`, `polkit-gnome-authentication-agent-1`, `lxqt-policykit-agent` or `mate-polkit`. |
| `daemon_unavailable` | Run `systemctl --user status tuxpilot-ui`. Make sure your compositor imports the environment into systemd (`dbus-update-activation-environment --systemd --all` in your Hyprland/Sway config), then re-run `tuxpilot install-mcp`. |
| `ImportError: gi` / `Namespace Gtk not available` | Install the GTK4/Libadwaita introspection packages above, and create the venv with the distro's Python and `--system-site-packages`. |
| Journal reads come back empty | Add yourself to the `systemd-journal` (or `adm`) group, then log out and back in. |
| The window doesn't come to the front on Wayland | Expected: Wayland stops apps from stealing focus. Use the notification's *Review* button or click the taskbar entry. |
| No notification appears | A notification daemon is required (included in all major desktops; on tiling WMs use `mako`, `dunst` or `swaync`). The window still opens. |

## Development

```bash
.venv/bin/pytest -v
```

The suite (230+ tests) covers catastrophic-command blocking, custom config rules,
symlink-traversal attacks, output truncation, plugin discovery and failure isolation, socket
permissions and peer credentials, many concurrent IPC requests resolving independently,
timeouts and disconnects, the `set -e` runner and audit-log rotation. Warnings are errors, so
leaked sockets fail the build.

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to add a tool or a distro provider.

## License

MIT. See [LICENSE](LICENSE).

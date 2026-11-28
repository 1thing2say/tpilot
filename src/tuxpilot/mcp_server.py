"""``tuxpilot-mcp``: stdio MCP server exposing diagnostics + propose_remediation.

stdout carries the MCP JSON-RPC stream, so this module never prints: logging is
configured to stderr before anything else runs, and every subprocess gets
stdin=/dev/null and captured output.
"""

from __future__ import annotations

import asyncio
import logging
import os
import sys
from pathlib import Path
from typing import Any, Literal

from tuxpilot import __version__
from tuxpilot.config import Config, load_config
from tuxpilot.protocol import (
    MAX_MESSAGE_BYTES,
    ProtocolError,
    RemediationRequest,
    RemediationResult,
    decode_message,
    default_socket_path,
    encode_message,
    verify_peer,
    verify_socket_file,
)
from tuxpilot.registry import ToolRegistry, build_registry
from tuxpilot.safety import assess_proposal, normalize_commands

log = logging.getLogger("tuxpilot.mcp")

INSTRUCTIONS = """\
TuxPilot gives you read-only diagnostics for this Linux machine and a way to
PROPOSE fixes. You can never execute commands directly.

Workflow:
1. Orient with get_system_overview, then use the focused tools
   (get_failed_systemd_units, read_journal_logs, inspect_network_stack,
   check_disk_and_mounts, check_package_health, read_config_file).
2. When you know the fix, call propose_remediation with a plain-English
   diagnosis, the exact shell commands, an honest risk_level, requires_root,
   and a rollback_plan. A human reviews (and may edit) the commands in a
   desktop dialog; the call blocks until they approve or reject.
3. Read the result: status "approved" includes exit_code/stdout/stderr;
   "rejected" may include the user's feedback - do not re-propose the same
   thing without addressing it. "blocked" means TuxPilot's safety policy
   refused the commands outright.

Guidelines: prefer the smallest, reversible change; do not prefix commands
with sudo (set requires_root instead); one logical fix per proposal; commands
run with `set -e`, so the first failing step aborts the rest.
"""


def configure_logging(level: str | None = None) -> None:
    """Route all logging to stderr (stdout is reserved for MCP)."""
    root = logging.getLogger()
    for handler in list(root.handlers):
        root.removeHandler(handler)
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    root.addHandler(handler)
    root.setLevel(level or os.environ.get("TUXPILOT_LOG_LEVEL", "WARNING").upper())


async def send_proposal(
    request: RemediationRequest,
    socket_path: Path,
    timeout: float,
) -> RemediationResult:
    """Send a proposal to the approval daemon and wait for the human's decision.

    If this coroutine is cancelled (the MCP client disconnected or cancelled the
    tool call) a ``cancel`` message is sent so the dialog is withdrawn.
    """
    rid = request.request_id
    try:
        verify_socket_file(socket_path)
        reader, writer = await asyncio.wait_for(
            asyncio.open_unix_connection(str(socket_path), limit=MAX_MESSAGE_BYTES), timeout=5
        )
    except (TimeoutError, FileNotFoundError, ConnectionRefusedError) as exc:
        return RemediationResult(
            request_id=rid, status="daemon_unavailable",
            message=(f"The TuxPilot approval UI is not running ({type(exc).__name__}: {socket_path}). "
                     "Ask the user to start it: `systemctl --user start tuxpilot-ui` or run `tuxpilot-ui`. "
                     "Nothing was executed."),
        )
    except PermissionError as exc:
        return RemediationResult(request_id=rid, status="error",
                                 message=f"Refusing to talk to an untrusted socket: {exc}")

    try:
        try:
            verify_peer(writer.get_extra_info("socket"))  # daemon must be *our* uid
        except (PermissionError, OSError) as exc:
            return RemediationResult(request_id=rid, status="error",
                                     message=f"Socket peer is not trusted: {exc}")
        writer.write(encode_message("propose", request=request.to_dict()))
        await writer.drain()

        deadline = asyncio.get_running_loop().time() + timeout
        while True:
            remaining = deadline - asyncio.get_running_loop().time()
            if remaining <= 0:
                raise TimeoutError
            line = await asyncio.wait_for(reader.readline(), timeout=remaining)
            if not line:
                return RemediationResult(request_id=rid, status="error",
                                         message="Approval daemon closed the connection unexpectedly")
            msg = decode_message(line)
            if msg["type"] == "ack":
                log.info("proposal %s queued (%s pending)", rid, msg.get("pending"))
                continue
            if msg["type"] == "error" and msg.get("request_id") in (rid, None):
                return RemediationResult(request_id=rid, status="error", message=str(msg.get("error")))
            if msg["type"] == "result":
                result = RemediationResult.from_dict(msg["result"])
                if result.request_id == rid:
                    return result
    except asyncio.CancelledError:
        try:
            writer.write(encode_message("cancel", request_id=rid))
            await asyncio.wait_for(writer.drain(), timeout=1)
        except Exception:
            pass
        raise
    except TimeoutError:
        try:
            writer.write(encode_message("cancel", request_id=rid))
            await writer.drain()
        except Exception:
            pass
        return RemediationResult(request_id=rid, status="timeout",
                                 message="Timed out waiting for the approval daemon; nothing was executed")
    except (ProtocolError, ConnectionError, OSError) as exc:
        return RemediationResult(request_id=rid, status="error", message=f"IPC failure: {exc}")
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


def build_server(cfg: Config | None = None, registry: ToolRegistry | None = None) -> Any:
    from mcp.server.fastmcp import FastMCP

    from tuxpilot.tools import set_config

    cfg = cfg or load_config()
    set_config(cfg)
    registry = registry or build_registry()
    mcp = FastMCP("tuxpilot", instructions=INSTRUCTIONS, log_level="WARNING")
    registry.register_all(mcp, max_output_bytes=cfg.max_output_bytes)
    socket_path = default_socket_path(cfg.socket_path)

    async def propose_remediation(
        diagnosis: str,
        commands: list[str],
        risk_level: Literal["LOW", "MEDIUM", "HIGH"] = "MEDIUM",
        requires_root: bool = False,
        rollback_plan: str | None = None,
        reasoning: str | None = None,
    ) -> dict[str, Any]:
        """Propose shell commands to fix a diagnosed problem. NOTHING runs
        unless the human approves it in the TuxPilot desktop dialog, where they
        can also edit the commands. Blocks until approve/reject/timeout.

        Args:
            diagnosis: Plain-English explanation of the problem, for a
                non-expert user.
            commands: Shell command lines, executed in order with `set -e`.
                Do not prefix with sudo; set requires_root instead.
            risk_level: Your honest risk rating. TuxPilot also rates the
                commands itself and shows the higher of the two.
            requires_root: Run elevated via pkexec (polkit password prompt).
            rollback_plan: How to undo the change if it goes wrong.
            reasoning: Optional extra detail on why these commands fix it.

        Returns a dict with status (approved | rejected | timeout | cancelled |
        blocked | error | daemon_unavailable) and, if executed, exit_code,
        stdout, stderr, executed_commands and edited (true if the human changed
        the commands).
        """
        try:
            clean, stripped = normalize_commands(commands)
        except ValueError as exc:
            return {"status": "error", "message": f"invalid commands: {exc}"}
        risk = assess_proposal(clean, risk_level, requires_root or stripped, cfg)
        if risk.blocked:
            # Fail fast without bothering the human; the daemon re-checks anyway.
            return {"status": "blocked", "risk": risk.to_dict(),
                    "message": "Refused by TuxPilot safety policy: " + "; ".join(risk.reasons)}
        request = RemediationRequest(
            diagnosis=diagnosis,
            commands=clean,
            risk_level=risk_level,
            requires_root=bool(requires_root or stripped),
            rollback_plan=rollback_plan or None,
            reasoning=reasoning or None,
            client=f"tuxpilot-mcp/{__version__} pid={os.getpid()}",
        )
        try:
            request.validate()
        except ProtocolError as exc:
            return {"status": "error", "message": str(exc)}
        # Allow the daemon's own timeout to fire first so its result wins.
        result = await send_proposal(request, socket_path, timeout=cfg.approval_timeout_sec + cfg.execution_timeout_sec + 30)
        out = result.to_dict()
        if stripped:
            out.setdefault("notes", []).append("leading sudo was removed; elevation is handled by pkexec")
        return out

    from mcp.types import ToolAnnotations

    mcp.add_tool(
        propose_remediation,
        name="propose_remediation",
        annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True,
                                    idempotentHint=False, openWorldHint=False),
    )
    return mcp


def main() -> None:
    configure_logging()
    try:
        cfg = load_config()
    except Exception as exc:  # invalid config.toml: fail loudly on stderr
        log.error("could not load config: %s", exc)
        raise SystemExit(2) from exc
    server = build_server(cfg)
    log.info("tuxpilot-mcp %s starting (stdio)", __version__)
    server.run(transport="stdio")


if __name__ == "__main__":
    main()

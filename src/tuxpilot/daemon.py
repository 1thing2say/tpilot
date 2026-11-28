"""Approval daemon: multi-client asyncio Unix-socket server + ``set -e`` runner.

The daemon is UI-agnostic. ``tuxpilot-ui`` embeds it and wires the tracker
listener to GTK via ``GLib.idle_add``; tests drive it programmatically.

Threading model
---------------
* The asyncio server runs in its own ``threading.Thread`` with a private loop.
* Proposals become ``concurrent.futures.Future`` objects in a thread-safe
  ``RequestTracker`` keyed by UUID4 ``request_id``.
* ``approve()`` / ``reject()`` may be called from any thread (usually the GTK
  main thread). Approved scripts execute in a dedicated worker thread so neither
  the UI nor the IPC loop ever blocks.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import logging
import os
import signal
import socket
import stat
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Callable

from tuxpilot import __version__
from tuxpilot.config import Config
from tuxpilot.protocol import (
    MAX_MESSAGE_BYTES,
    AuditLog,
    ProtocolError,
    RemediationRequest,
    RemediationResult,
    RequestTracker,
    decode_message,
    default_socket_path,
    encode_message,
    ensure_socket_dir,
    verify_peer,
)
from tuxpilot.safety import (
    RiskAssessment,
    assess_proposal,
    normalize_commands,
    truncate_text,
)

log = logging.getLogger(__name__)

SAFE_PATH = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
OutputCallback = Callable[[str, str], None]  # (stream: "stdout"|"stderr", text)


class DaemonAlreadyRunning(RuntimeError):
    pass


class CommandBlocked(PermissionError):
    def __init__(self, risk: RiskAssessment) -> None:
        super().__init__("; ".join(risk.reasons) or "blocked by safety policy")
        self.risk = risk


# --------------------------------------------------------------------------- #
# Script execution
# --------------------------------------------------------------------------- #


def build_script(commands: list[str]) -> str:
    """Join approved commands so the first failing step aborts the rest."""
    return "set -e\n" + "\n".join(commands)


def build_argv(script: str, as_root: bool) -> list[str]:
    if as_root:
        return ["pkexec", "/usr/bin/env", SAFE_PATH, "/bin/sh", "-c", script]
    return ["/bin/sh", "-c", script]


def run_script(
    commands: list[str],
    as_root: bool,
    *,
    timeout: float = 900.0,
    on_output: OutputCallback | None = None,
    max_bytes: int = 32 * 1024,
    max_lines: int = 200,
) -> dict[str, Any]:
    """Execute approved commands (shell=False argv) and stream their output.

    Returns ``{exit_code, stdout, stderr, truncated, duration_sec, message}``.
    The streamed output is complete; the returned copy is truncated (tail) for
    the LLM.
    """
    argv = build_argv(build_script(commands), as_root)
    started = time.monotonic()
    hard_cap = 8 * 1024 * 1024  # never buffer more than this per stream
    buffers: dict[str, list[str]] = {"stdout": [], "stderr": []}
    sizes = {"stdout": 0, "stderr": 0}

    try:
        proc = subprocess.Popen(
            argv,
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
    except OSError as exc:
        return {"exit_code": None, "stdout": "", "stderr": str(exc), "truncated": False,
                "duration_sec": 0.0, "message": f"could not start: {exc}"}

    def pump(name: str, pipe: Any) -> None:
        for raw in iter(pipe.readline, b""):
            text = raw.decode("utf-8", errors="replace")
            if sizes[name] < hard_cap:
                buffers[name].append(text)
                sizes[name] += len(raw)
            if on_output is not None:
                try:
                    on_output(name, text)
                except Exception:  # pragma: no cover
                    log.exception("output callback failed")
        pipe.close()

    readers = [
        threading.Thread(target=pump, args=("stdout", proc.stdout), daemon=True),
        threading.Thread(target=pump, args=("stderr", proc.stderr), daemon=True),
    ]
    for t in readers:
        t.start()

    message = None
    try:
        code: int | None = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        message = f"execution timed out after {timeout:g}s; terminated"
        for sig in (signal.SIGTERM, signal.SIGKILL):
            try:
                os.killpg(proc.pid, sig)
            except (ProcessLookupError, PermissionError):
                pass
            try:
                proc.wait(timeout=5)
                break
            except subprocess.TimeoutExpired:
                continue
        code = proc.returncode
    for t in readers:
        t.join(timeout=5)

    if as_root and code in (126, 127) and message is None:
        message = (
            f"pkexec exited with {code}: authentication was cancelled/denied, no polkit "
            "authentication agent is running, or the command could not be executed"
        )
    out = truncate_text("".join(buffers["stdout"]), max_bytes, max_lines, "tail")
    err = truncate_text("".join(buffers["stderr"]), max(1024, max_bytes // 2), max(20, max_lines // 2), "tail")
    return {
        "exit_code": code,
        "stdout": out.text,
        "stderr": err.text,
        "truncated": out.truncated or err.truncated or sizes["stdout"] >= hard_cap,
        "duration_sec": round(time.monotonic() - started, 3),
        "message": message,
    }


# --------------------------------------------------------------------------- #
# Daemon
# --------------------------------------------------------------------------- #


def _socket_alive(path: Path) -> bool:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(0.5)
    try:
        s.connect(str(path))
        return True
    except OSError:
        return False
    finally:
        s.close()


def bind_private_socket(path: Path) -> socket.socket:
    """Create a listening Unix socket at ``path`` with mode 0600.

    Refuses to clobber a live daemon; removes a stale socket we own.
    """
    ensure_socket_dir(path)
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        st = None
    if st is not None:
        if not stat.S_ISSOCK(st.st_mode):
            raise FileExistsError(f"{path} exists and is not a socket")
        if st.st_uid != os.getuid():
            raise PermissionError(f"{path} is owned by uid {st.st_uid}")
        if _socket_alive(path):
            raise DaemonAlreadyRunning(f"another TuxPilot daemon is listening on {path}")
        path.unlink()

    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    old_umask = os.umask(0o177)  # socket is born 0600: no window where it is wider
    try:
        sock.bind(str(path))
    except Exception:
        sock.close()
        raise
    finally:
        os.umask(old_umask)
    os.chmod(path, 0o600)
    sock.listen(64)
    sock.setblocking(False)
    return sock


def _await_concurrent(fut: concurrent.futures.Future) -> asyncio.Future:
    """Bridge a concurrent Future into the running loop WITHOUT cancel propagation.

    (``asyncio.wrap_future`` would cancel the source future when the waiter is
    cancelled by a timeout, losing a result that arrives a moment later.)
    """
    loop = asyncio.get_running_loop()
    afut: asyncio.Future = loop.create_future()

    def _done(src: concurrent.futures.Future) -> None:
        def _set() -> None:
            if not afut.done():
                afut.set_result(src.result())

        try:
            loop.call_soon_threadsafe(_set)
        except RuntimeError:  # loop already closed
            pass

    fut.add_done_callback(_done)
    return afut


class ApprovalDaemon:
    def __init__(
        self,
        cfg: Config | None = None,
        socket_path: Path | str | None = None,
        audit: AuditLog | None = None,
        expected_uid: int | None = None,
    ) -> None:
        self.cfg = cfg or Config()
        self.socket_path = Path(socket_path) if socket_path else default_socket_path(self.cfg.socket_path)
        self.audit = audit or AuditLog(max_bytes=self.cfg.audit_max_bytes,
                                       retention_days=self.cfg.audit_retention_days)
        self.expected_uid = os.getuid() if expected_uid is None else expected_uid
        self.tracker = RequestTracker()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._server: asyncio.AbstractServer | None = None
        self._ready = threading.Event()
        self._startup_error: BaseException | None = None
        self._sock_ino: int | None = None
        self._writers: set[asyncio.StreamWriter] = set()

    # ---- lifecycle ------------------------------------------------------- #

    def start(self, timeout: float = 10.0) -> None:
        """Bind the socket and start the IPC thread. Raises on bind failure."""
        sock = bind_private_socket(self.socket_path)
        self._sock_ino = os.lstat(self.socket_path).st_ino
        self._thread = threading.Thread(target=self._thread_main, args=(sock,),
                                        name="tuxpilot-ipc", daemon=True)
        self._thread.start()
        if not self._ready.wait(timeout):
            raise RuntimeError("IPC thread did not start in time")
        if self._startup_error:
            raise self._startup_error
        log.info("TuxPilot daemon listening on %s", self.socket_path)

    def _thread_main(self, sock: socket.socket) -> None:
        loop = asyncio.new_event_loop()
        self._loop = loop
        try:
            self._server = loop.run_until_complete(
                asyncio.start_unix_server(self._handle_client, sock=sock, limit=MAX_MESSAGE_BYTES)
            )
        except BaseException as exc:  # pragma: no cover
            self._startup_error = exc
            self._ready.set()
            loop.close()
            return
        self._ready.set()
        try:
            loop.run_forever()
        finally:
            pending = [t for t in asyncio.all_tasks(loop) if not t.done()]
            for task in pending:
                task.cancel()
            if pending:
                loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
            loop.run_until_complete(asyncio.sleep(0))
            loop.run_until_complete(loop.shutdown_asyncgens())
            loop.close()

    def stop(self, timeout: float = 5.0) -> None:
        for rid in self.tracker.pending_ids():
            if not self.cancel(rid, "TuxPilot daemon shutting down"):
                # Already executing: the worker still audits the outcome, but the
                # MCP client must not wait for a result that can't be delivered.
                self.tracker.resolve(rid, RemediationResult(
                    request_id=rid, status="cancelled",
                    message="TuxPilot daemon shut down while the command was running; outcome unknown"),
                    before_emit=lambda rid=rid: self.audit.append(
                        "cancelled", request_id=rid, reason="daemon shutdown during execution"))
        loop = self._loop
        if loop is not None and loop.is_running():
            async def _shutdown() -> None:
                # Drain in-flight accepts BEFORE closing the server: on CPython 3.12
                # a connection accepted just before Server.close() fails transport
                # creation (AssertionError in Server._attach) and its socket leaks.
                await asyncio.sleep(0.05)
                if self._server is not None:
                    self._server.close()
                    if hasattr(self._server, "close_clients"):  # Python >= 3.13
                        self._server.close_clients()
                for w in list(self._writers):
                    w.close()
                me = asyncio.current_task()
                handlers = [t for t in asyncio.all_tasks() if t is not me and not t.done()]
                for task in handlers:
                    task.cancel()
                if handlers:
                    await asyncio.gather(*handlers, return_exceptions=True)
                if self._server is not None:
                    try:
                        await asyncio.wait_for(self._server.wait_closed(), 2)
                    except TimeoutError:  # pragma: no cover
                        pass
                # Let transports finish their scheduled connection_lost callbacks.
                for _ in range(3):
                    await asyncio.sleep(0)

            fut = asyncio.run_coroutine_threadsafe(_shutdown(), loop)
            try:
                fut.result(timeout)
            except Exception:  # pragma: no cover
                log.exception("error closing server")
            loop.call_soon_threadsafe(loop.stop)
        if self._thread is not None:
            self._thread.join(timeout)
        self._remove_socket()

    def _remove_socket(self) -> None:
        try:
            st = os.lstat(self.socket_path)
            if self._sock_ino is not None and st.st_ino == self._sock_ino:
                self.socket_path.unlink()
        except FileNotFoundError:
            pass

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    # ---- IPC ------------------------------------------------------------- #

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        sock = writer.get_extra_info("socket")
        try:
            peer_pid, _, _ = verify_peer(sock, self.expected_uid)
        except (PermissionError, OSError) as exc:
            log.warning("rejected IPC peer: %s", exc)
            self.audit.append("peer_rejected", error=str(exc))
            try:
                writer.write(encode_message("error", error="permission denied", request_id=None))
                await writer.drain()
            except (ConnectionError, OSError):
                pass
            writer.close()
            return

        self._writers.add(writer)
        write_lock = asyncio.Lock()
        owned: set[str] = set()
        tasks: set[asyncio.Task] = set()

        async def send(msg_type: str, **payload: Any) -> None:
            async with write_lock:
                writer.write(encode_message(msg_type, **payload))
                await writer.drain()

        try:
            while True:
                try:
                    line = await reader.readline()
                except (ValueError, asyncio.LimitOverrunError):
                    await send("error", error="message too large", request_id=None)
                    break
                if not line:
                    break  # EOF: client disconnected
                try:
                    msg = decode_message(line)
                except (ProtocolError, UnicodeDecodeError) as exc:
                    await send("error", error=str(exc), request_id=None)
                    continue
                kind = msg["type"]
                if kind == "ping":
                    await send("pong", daemon_version=__version__, pending=len(self.tracker))
                elif kind == "propose":
                    task = asyncio.create_task(self._handle_proposal(msg, send, peer_pid, owned))
                    tasks.add(task)
                    task.add_done_callback(tasks.discard)
                elif kind == "cancel":
                    rid = msg.get("request_id")
                    if isinstance(rid, str) and rid in owned:
                        self.cancel(rid, "cancelled by MCP client")
                    else:
                        await send("error", error="unknown request_id", request_id=rid)
                else:
                    await send("error", error=f"unknown message type {kind!r}", request_id=None)
        except (ConnectionError, OSError):
            pass
        finally:
            # Client went away: withdraw its still-pending (not yet running) proposals.
            for rid in list(owned):
                self.cancel(rid, "MCP client disconnected")
            for task in list(tasks):
                task.cancel()
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)
            writer.close()
            self._writers.discard(writer)
            try:
                await writer.wait_closed()
            except (ConnectionError, OSError):
                pass

    async def _handle_proposal(self, msg: dict[str, Any], send: Callable[..., Any],
                               peer_pid: int, owned: set[str]) -> None:
        raw = msg.get("request")
        rid_hint = raw.get("request_id") if isinstance(raw, dict) else None
        try:
            req = RemediationRequest.from_dict(raw)
            req.commands, req.sudo_stripped = normalize_commands(req.commands)
        except (ProtocolError, ValueError) as exc:
            await send("error", error=f"invalid proposal: {exc}", request_id=rid_hint)
            return

        risk = assess_proposal(req.commands, req.risk_level, req.requires_root or req.sudo_stripped, self.cfg)
        req.assessed_risk = risk.to_dict()
        req.requires_root = risk.needs_root

        if risk.blocked:
            result = RemediationResult(
                request_id=req.request_id, status="blocked", risk=risk.to_dict(),
                message="Refused by TuxPilot safety policy before reaching the user: " + "; ".join(risk.reasons),
            )
            self.audit.append("blocked", request_id=req.request_id, commands=req.commands,
                              risk=risk.to_dict(), diagnosis=req.diagnosis[:500], client_pid=peer_pid)
            await send("result", result=result.to_dict())
            return

        try:
            fut = self.tracker.register(req, peer_pid)
        except ProtocolError as exc:
            await send("error", error=str(exc), request_id=req.request_id)
            return
        owned.add(req.request_id)
        self.audit.append("proposed", request_id=req.request_id, commands=req.commands,
                          risk=risk.to_dict(), requires_root=req.requires_root,
                          diagnosis=req.diagnosis[:500], client=req.client, client_pid=peer_pid)
        try:
            await send("ack", request_id=req.request_id, risk=risk.to_dict(),
                       pending=len(self.tracker))
        except (ConnectionError, OSError):
            self.cancel(req.request_id, "MCP client disconnected")
            return

        try:
            result = await asyncio.wait_for(_await_concurrent(fut), timeout=self.cfg.approval_timeout_sec)
        except TimeoutError:
            timed_out = RemediationResult(
                request_id=req.request_id, status="timeout",
                message=f"No decision within {self.cfg.approval_timeout_sec:g}s; nothing was executed",
            )
            self.tracker.resolve_if_idle(
                req.request_id, timed_out,
                before_emit=lambda: self.audit.append("timeout", request_id=req.request_id))
            # Either our timeout result, or the execution result once it finishes.
            result = await _await_concurrent(fut) if not fut.done() else fut.result()
        finally:
            owned.discard(req.request_id)

        try:
            await send("result", result=result.to_dict())
        except (ConnectionError, OSError):
            log.info("client for %s disconnected before result delivery", req.request_id)

    # ---- decisions (callable from any thread) ---------------------------- #

    def get_request(self, request_id: str) -> RemediationRequest | None:
        entry = self.tracker.get(request_id)
        return entry.request if entry else None

    def reject(self, request_id: str, feedback: str | None = None,
               message: str = "Rejected by the user; nothing was executed") -> bool:
        feedback = (feedback or "").strip()[:2000] or None
        return self.tracker.resolve_if_idle(
            request_id,
            RemediationResult(request_id=request_id, status="rejected", feedback=feedback, message=message),
            before_emit=lambda: self.audit.append("rejected", request_id=request_id, feedback=feedback),
        )

    def cancel(self, request_id: str, message: str) -> bool:
        return self.tracker.resolve_if_idle(
            request_id, RemediationResult(request_id=request_id, status="cancelled", message=message),
            before_emit=lambda: self.audit.append("cancelled", request_id=request_id, reason=message),
        )

    def preview(self, request_id: str, commands: list[str], run_as_root: bool | None = None) -> RiskAssessment:
        """Re-assess (possibly edited) commands for live UI feedback."""
        req = self.get_request(request_id)
        level = req.risk_level if req else "LOW"
        root = bool(run_as_root) if run_as_root is not None else bool(req and req.requires_root)
        try:
            commands, stripped = normalize_commands(commands)
        except ValueError as exc:
            risk = RiskAssessment()
            risk.bump(risk.level, str(exc))
            return risk
        return assess_proposal(commands, level, root or stripped, self.cfg)

    def approve(
        self,
        request_id: str,
        commands: list[str] | None = None,
        run_as_root: bool | None = None,
        on_output: OutputCallback | None = None,
        on_done: Callable[[RemediationResult], None] | None = None,
    ) -> threading.Thread:
        """Execute a pending request (optionally with human-edited commands).

        Raises KeyError if the request is gone, ValueError for invalid edits,
        CommandBlocked if the final commands violate the safety policy, and
        RuntimeError if it is already running.
        """
        entry = self.tracker.get(request_id)
        if entry is None:
            raise KeyError(f"request {request_id} is no longer pending")
        req = entry.request
        final, stripped = normalize_commands(commands if commands is not None else req.commands)
        as_root = bool(run_as_root) if run_as_root is not None else req.requires_root
        as_root = as_root or stripped
        risk = assess_proposal(final, req.risk_level, as_root, self.cfg)
        if risk.blocked:
            self.audit.append("blocked", request_id=request_id, commands=final, risk=risk.to_dict(),
                              stage="approval")
            raise CommandBlocked(risk)
        if not self.tracker.mark_running(request_id):
            raise RuntimeError(f"request {request_id} is already running or resolved")

        edited = "\n".join(final).strip() != "\n".join(req.commands).strip()
        if not edited:
            final = list(req.commands)  # keep the original per-command structure
        self.audit.append("approved", request_id=request_id, commands=final, edited=edited,
                          elevated=as_root, risk=risk.to_dict())

        def worker() -> None:
            try:
                out = run_script(
                    final, as_root,
                    timeout=self.cfg.execution_timeout_sec,
                    on_output=on_output,
                    max_bytes=self.cfg.max_output_bytes,
                    max_lines=self.cfg.max_output_lines,
                )
                # exit_code is None only when the process could not be started.
                status = "error" if out["exit_code"] is None else "approved"
                result = RemediationResult(
                    request_id=request_id, status=status, exit_code=out["exit_code"],
                    stdout=out["stdout"], stderr=out["stderr"], truncated=out["truncated"],
                    executed_commands=final, edited=edited, elevated=as_root,
                    risk=risk.to_dict(), duration_sec=out["duration_sec"], message=out["message"],
                )
            except Exception as exc:  # pragma: no cover - defensive
                log.exception("execution failed")
                result = RemediationResult(request_id=request_id, status="error", message=str(exc),
                                           executed_commands=final, edited=edited, elevated=as_root)
            # Always audit an execution, even if the request was resolved
            # elsewhere meanwhile (e.g. daemon shutdown); audit before notifying.
            self.audit.append(
                "executed", request_id=request_id, exit_code=result.exit_code, status=result.status,
                edited=edited, elevated=as_root, duration_sec=result.duration_sec,
                stdout=truncate_text(result.stdout, 4096, 40, "tail").text,
                stderr=truncate_text(result.stderr, 2048, 20, "tail").text,
                message=result.message,
            )
            self.tracker.resolve(request_id, result)
            if on_done is not None:
                try:
                    on_done(result)
                except Exception:  # pragma: no cover
                    log.exception("on_done callback failed")

        thread = threading.Thread(target=worker, name=f"tuxpilot-run-{request_id[:8]}", daemon=True)
        thread.start()
        return thread

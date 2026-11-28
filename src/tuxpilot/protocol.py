"""Versioned NDJSON IPC protocol, UUID-keyed request tracking, and audit log.

Wire format
-----------
One JSON object per line (UTF-8, ``\\n`` terminated), max ``MAX_MESSAGE_BYTES``.
Every message carries ``"protocol_version": 1`` and a ``"type"``:

client -> daemon
    ``{"type": "propose", "request": {...RemediationRequest...}}``
    ``{"type": "cancel", "request_id": "<uuid4>"}``
    ``{"type": "ping"}``
daemon -> client
    ``{"type": "result", "result": {...RemediationResult...}}``
    ``{"type": "ack", "request_id": "...", "risk": {...}}``  (proposal queued)
    ``{"type": "pong", "daemon_version": "..."}``
    ``{"type": "error", "error": "...", "request_id": "..."|null}``
"""

from __future__ import annotations

import concurrent.futures
import fcntl
import json
import logging
import os
import socket
import stat
import struct
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, UTC
from pathlib import Path
from typing import Any, Callable, Iterator, Literal

from tuxpilot.config import data_dir

log = logging.getLogger(__name__)

PROTOCOL_VERSION = 1
MAX_MESSAGE_BYTES = 1024 * 1024
SOCKET_NAME = "tuxpilot.sock"

Status = Literal[
    "approved",      # executed (see exit_code)
    "rejected",      # human said no (or closed the window)
    "timeout",       # nobody answered within approval_timeout_sec
    "cancelled",     # MCP client went away / daemon shutting down
    "blocked",       # refused by the safety policy before reaching the human
    "error",         # execution could not start, invalid request, ...
    "daemon_unavailable",
]


class ProtocolError(ValueError):
    pass


# --------------------------------------------------------------------------- #
# Schemas
# --------------------------------------------------------------------------- #


def new_request_id() -> str:
    return str(uuid.uuid4())


def _valid_uuid(value: Any) -> bool:
    try:
        return isinstance(value, str) and str(uuid.UUID(value, version=4)) == value.lower()
    except ValueError:
        return False


@dataclass(slots=True)
class RemediationRequest:
    diagnosis: str
    commands: list[str]
    risk_level: str = "MEDIUM"
    requires_root: bool = False
    rollback_plan: str | None = None
    reasoning: str | None = None
    request_id: str = field(default_factory=new_request_id)
    created_at: float = field(default_factory=time.time)
    client: str = "unknown"
    # Filled in by the daemon after independent assessment:
    assessed_risk: dict[str, Any] | None = None
    sudo_stripped: bool = False

    def validate(self) -> None:
        if not _valid_uuid(self.request_id):
            raise ProtocolError("request_id must be a UUID4 string")
        if not isinstance(self.diagnosis, str) or not self.diagnosis.strip():
            raise ProtocolError("diagnosis must be a non-empty string")
        if len(self.diagnosis) > 16_000:
            raise ProtocolError("diagnosis too long")
        if not isinstance(self.commands, list) or not all(isinstance(c, str) for c in self.commands):
            raise ProtocolError("commands must be a list of strings")
        if str(self.risk_level).upper() not in ("LOW", "MEDIUM", "HIGH"):
            raise ProtocolError("risk_level must be LOW, MEDIUM or HIGH")
        self.risk_level = str(self.risk_level).upper()
        if not isinstance(self.requires_root, bool):
            raise ProtocolError("requires_root must be a boolean")
        for name in ("rollback_plan", "reasoning"):
            value = getattr(self, name)
            if value is not None and (not isinstance(value, str) or len(value) > 16_000):
                raise ProtocolError(f"{name} must be a string (max 16000 chars) or null")
        if not isinstance(self.client, str) or len(self.client) > 200:
            raise ProtocolError("client must be a short string")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Any) -> RemediationRequest:
        if not isinstance(data, dict):
            raise ProtocolError("request must be an object")
        allowed = {"diagnosis", "commands", "risk_level", "requires_root", "rollback_plan",
                   "reasoning", "request_id", "created_at", "client"}
        unknown = set(data) - allowed - {"assessed_risk", "sudo_stripped"}
        if unknown:
            raise ProtocolError(f"unknown request fields: {sorted(unknown)}")
        try:
            # assessed_risk / sudo_stripped are daemon-computed: never trust the client.
            req = cls(**{k: v for k, v in data.items() if k in allowed})
        except TypeError as exc:
            raise ProtocolError(f"invalid request: {exc}") from exc
        if not isinstance(req.created_at, (int, float)):
            req.created_at = time.time()
        req.validate()
        return req


@dataclass(slots=True)
class RemediationResult:
    request_id: str
    status: str
    exit_code: int | None = None
    stdout: str = ""
    stderr: str = ""
    truncated: bool = False
    executed_commands: list[str] | None = None
    edited: bool = False
    elevated: bool = False
    feedback: str | None = None
    risk: dict[str, Any] | None = None
    duration_sec: float | None = None
    message: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {k: v for k, v in asdict(self).items() if v is not None}

    @classmethod
    def from_dict(cls, data: Any) -> RemediationResult:
        if not isinstance(data, dict) or "request_id" not in data or "status" not in data:
            raise ProtocolError("result must include request_id and status")
        known = {f for f in cls.__dataclass_fields__}
        return cls(**{k: v for k, v in data.items() if k in known})


# --------------------------------------------------------------------------- #
# Framing
# --------------------------------------------------------------------------- #


def encode_message(msg_type: str, **payload: Any) -> bytes:
    msg = {"protocol_version": PROTOCOL_VERSION, "type": msg_type, **payload}
    data = json.dumps(msg, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8")
    if len(data) >= MAX_MESSAGE_BYTES:
        raise ProtocolError("message too large")
    return data + b"\n"


def decode_message(line: bytes | str) -> dict[str, Any]:
    if isinstance(line, bytes):
        if len(line) > MAX_MESSAGE_BYTES:
            raise ProtocolError("message too large")
        line = line.decode("utf-8", errors="strict")
    try:
        msg = json.loads(line)
    except json.JSONDecodeError as exc:
        raise ProtocolError(f"invalid JSON: {exc.msg}") from exc
    if not isinstance(msg, dict):
        raise ProtocolError("message must be a JSON object")
    version = msg.get("protocol_version")
    if version != PROTOCOL_VERSION:
        raise ProtocolError(f"unsupported protocol_version {version!r} (expected {PROTOCOL_VERSION})")
    if not isinstance(msg.get("type"), str):
        raise ProtocolError("message type missing")
    return msg


# --------------------------------------------------------------------------- #
# Socket location & peer verification
# --------------------------------------------------------------------------- #


def _secure_private_dir(path: Path) -> bool:
    """True if ``path`` is a real directory owned by us and not group/world accessible."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return (
        stat.S_ISDIR(st.st_mode)
        and st.st_uid == os.getuid()
        and (st.st_mode & 0o077) == 0
    )


def default_socket_path(configured: str = "") -> Path:
    """Resolve the daemon socket path.

    1. ``socket_path`` from config / ``TUXPILOT_SOCKET`` env var.
    2. ``$XDG_RUNTIME_DIR/tuxpilot.sock`` if that dir is private and ours.
    3. ``/tmp/tuxpilot-$UID/tuxpilot.sock`` inside a 0700 directory we own.

    The fallback deliberately uses a private *directory* instead of a bare
    ``/tmp/tuxpilot-$UID.sock``: another local user could pre-create a socket at
    a predictable /tmp path and impersonate the daemon. ``ensure_socket_dir``
    refuses to use the directory if it is not owned by us with mode 0700.
    """
    explicit = os.environ.get("TUXPILOT_SOCKET") or configured
    if explicit:
        return Path(explicit).expanduser()
    runtime = os.environ.get("XDG_RUNTIME_DIR")
    if runtime and os.path.isabs(runtime) and _secure_private_dir(Path(runtime)):
        return Path(runtime) / SOCKET_NAME
    return Path(f"/tmp/tuxpilot-{os.getuid()}") / SOCKET_NAME


def ensure_socket_dir(socket_path: Path, create: bool = True) -> None:
    """Make sure the socket's parent dir is private (0700, owned by us, not a symlink)."""
    parent = socket_path.parent
    runtime = os.environ.get("XDG_RUNTIME_DIR")
    if runtime and parent == Path(runtime):
        if not _secure_private_dir(parent):
            raise PermissionError(f"{parent} is not a private directory owned by uid {os.getuid()}")
        return
    if not parent.exists() and create:
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(parent, 0o700)
    if not _secure_private_dir(parent):
        raise PermissionError(
            f"refusing to use {parent}: it must be a real directory owned by uid "
            f"{os.getuid()} with mode 0700 (possible socket hijack attempt)"
        )


PEERCRED_FMT = "3i"


def peer_credentials(sock: socket.socket) -> tuple[int, int, int]:
    """Return (pid, uid, gid) of the process on the other end of a Unix socket."""
    raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize(PEERCRED_FMT))
    pid, uid, gid = struct.unpack(PEERCRED_FMT, raw)
    return pid, uid, gid


def verify_peer(sock: socket.socket, expected_uid: int | None = None) -> tuple[int, int, int]:
    """Raise PermissionError unless the peer runs as ``expected_uid`` (default: us)."""
    expected = os.getuid() if expected_uid is None else expected_uid
    pid, uid, gid = peer_credentials(sock)
    if uid != expected:
        raise PermissionError(f"peer pid={pid} uid={uid} does not match expected uid {expected}")
    return pid, uid, gid


def verify_socket_file(socket_path: Path) -> None:
    """Client-side check that the socket file itself is ours and not world-accessible."""
    st = os.lstat(socket_path)
    if not stat.S_ISSOCK(st.st_mode):
        raise PermissionError(f"{socket_path} is not a socket")
    if st.st_uid != os.getuid():
        raise PermissionError(f"{socket_path} is owned by uid {st.st_uid}, not {os.getuid()}")
    if st.st_mode & 0o077:
        raise PermissionError(f"{socket_path} has insecure mode {oct(st.st_mode & 0o777)}")


# --------------------------------------------------------------------------- #
# Concurrent request tracking
# --------------------------------------------------------------------------- #


@dataclass(slots=True)
class PendingEntry:
    request: RemediationRequest
    future: concurrent.futures.Future
    peer_pid: int | None = None
    running: bool = False


class RequestTracker:
    """Thread-safe ``dict[request_id, Future]`` with ordered queue semantics.

    Futures are resolved from any thread (GTK main thread, runner threads, the
    asyncio thread). Resolution is first-wins: once a request is resolved, later
    attempts (e.g. a timeout racing with a click) are ignored and return False.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._entries: dict[str, PendingEntry] = {}
        self._listeners: list[Callable[[str, str, Any], None]] = []

    def add_listener(self, callback: Callable[[str, str, Any], None]) -> None:
        """callback(event, request_id, obj).

        ``event`` is ``'added'`` (obj = RemediationRequest) or ``'removed'``
        (obj = RemediationResult). Called on whichever thread changed the state.
        """
        with self._lock:
            self._listeners.append(callback)

    def _emit(self, event: str, request_id: str, obj: Any) -> None:
        for cb in list(self._listeners):
            try:
                cb(event, request_id, obj)
            except Exception:  # pragma: no cover - listener bugs must not break IPC
                log.exception("tracker listener failed")

    def register(self, request: RemediationRequest, peer_pid: int | None = None) -> concurrent.futures.Future:
        with self._lock:
            if request.request_id in self._entries:
                raise ProtocolError(f"duplicate request_id {request.request_id}")
            fut: concurrent.futures.Future = concurrent.futures.Future()
            self._entries[request.request_id] = PendingEntry(request, fut, peer_pid)
        self._emit("added", request.request_id, request)
        return fut

    def get(self, request_id: str) -> PendingEntry | None:
        with self._lock:
            return self._entries.get(request_id)

    def mark_running(self, request_id: str) -> bool:
        """Claim a request for execution. False if it is gone or already running."""
        with self._lock:
            entry = self._entries.get(request_id)
            if entry is None or entry.running or entry.future.done():
                return False
            entry.running = True
            return True

    def resolve(self, request_id: str, result: RemediationResult,
                before_emit: Callable[[], None] | None = None) -> bool:
        """Resolve a request (first wins). ``before_emit`` runs only if this call
        won, before listeners are notified (used to write the audit entry first)."""
        with self._lock:
            entry = self._entries.pop(request_id, None)
        return self._finish(entry, request_id, result, before_emit)

    def resolve_if_idle(self, request_id: str, result: RemediationResult,
                        before_emit: Callable[[], None] | None = None) -> bool:
        """Resolve unless a command is currently executing for this request.

        The idle check and removal are atomic, so a concurrent ``mark_running``
        can never execute a request that is being rejected/cancelled/timed out.
        """
        with self._lock:
            entry = self._entries.get(request_id)
            if entry is None or entry.running:
                return False
            del self._entries[request_id]
        return self._finish(entry, request_id, result, before_emit)

    def _finish(self, entry: PendingEntry | None, request_id: str, result: RemediationResult,
                before_emit: Callable[[], None] | None) -> bool:
        if entry is None:
            return False
        if before_emit is not None:
            try:
                before_emit()
            except Exception:  # pragma: no cover - auditing must not lose the result
                log.exception("before_emit hook failed")
        if not entry.future.done():
            entry.future.set_result(result)
        self._emit("removed", request_id, result)
        return True

    def pending_ids(self) -> list[str]:
        with self._lock:
            return list(self._entries)

    def pending(self) -> list[RemediationRequest]:
        with self._lock:
            return [e.request for e in self._entries.values()]

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    def cancel_all(self, message: str) -> None:
        for rid in self.pending_ids():
            self.resolve(rid, RemediationResult(request_id=rid, status="cancelled", message=message))


# --------------------------------------------------------------------------- #
# Audit log (JSONL, 0600, size-based rotation + age-based retention)
# --------------------------------------------------------------------------- #


def default_audit_path() -> Path:
    return data_dir() / "audit.jsonl"


class AuditLog:
    def __init__(self, path: Path | None = None, max_bytes: int = 5 * 1024 * 1024,
                 retention_days: int = 30) -> None:
        self.path = Path(path) if path else default_audit_path()
        self.max_bytes = max_bytes
        self.retention_days = retention_days
        self._lock = threading.Lock()

    def _ensure_dir(self) -> None:
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)

    def append(self, event: str, **fields: Any) -> dict[str, Any]:
        entry = {
            "ts": datetime.now(UTC).isoformat(timespec="seconds"),
            "event": event,
            **fields,
        }
        line = json.dumps(entry, ensure_ascii=False, default=str) + "\n"
        with self._lock:
            self._ensure_dir()
            self._rotate_if_needed()
            fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                os.fchmod(fd, 0o600)
                os.write(fd, line.encode("utf-8"))
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)
        return entry

    def _rotate_if_needed(self) -> None:
        try:
            size = self.path.stat().st_size
        except FileNotFoundError:
            size = 0
        if size >= self.max_bytes:
            stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%f")
            rotated = self.path.with_name(f"{self.path.name}.{stamp}")
            os.replace(self.path, rotated)
            log.info("rotated audit log to %s", rotated)
        self.prune()

    def rotated_files(self) -> list[Path]:
        return sorted(self.path.parent.glob(f"{self.path.name}.*"))

    def prune(self, now: float | None = None) -> list[Path]:
        cutoff = (now or time.time()) - self.retention_days * 86400
        removed = []
        for old in self.rotated_files():
            try:
                if old.stat().st_mtime < cutoff:
                    old.unlink()
                    removed.append(old)
            except FileNotFoundError:
                continue
        return removed

    def iter_entries(self) -> Iterator[dict[str, Any]]:
        try:
            with self.path.open("r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        yield json.loads(line)
                    except json.JSONDecodeError:
                        continue
        except FileNotFoundError:
            return

    def recent(self, limit: int = 200) -> list[dict[str, Any]]:
        from collections import deque

        return list(deque(self.iter_entries(), maxlen=limit))

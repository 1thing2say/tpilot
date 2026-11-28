"""Daemon IPC: socket security, concurrent UUID-keyed requests, timeouts, cancellation,
the set -e runner and the audit log."""

from __future__ import annotations

import asyncio
import json
import os
import queue
import random
import socket
import stat
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from tuxpilot.config import Config
from tuxpilot.daemon import (
    SAFE_PATH,
    ApprovalDaemon,
    CommandBlocked,
    DaemonAlreadyRunning,
    bind_private_socket,
    build_argv,
    build_script,
    run_script,
)
from tuxpilot.mcp_server import send_proposal
from tuxpilot.protocol import (
    PROTOCOL_VERSION,
    AuditLog,
    ProtocolError,
    RemediationRequest,
    RequestTracker,
    decode_message,
    default_socket_path,
    encode_message,
    ensure_socket_dir,
    verify_socket_file,
)


class Human:
    """Simulates the UI: records tracker events on a queue (any thread)."""

    def __init__(self, daemon: ApprovalDaemon) -> None:
        self.added: queue.Queue[RemediationRequest] = queue.Queue()
        self.removed: queue.Queue[tuple[str, Any]] = queue.Queue()
        daemon.tracker.add_listener(self._on_event)

    def _on_event(self, event: str, rid: str, obj: Any) -> None:
        (self.added.put(obj) if event == "added" else self.removed.put((rid, obj)))

    def next_request(self, timeout: float = 5.0) -> RemediationRequest:
        return self.added.get(timeout=timeout)


def make_daemon(tmp: Path, **cfg_kwargs: Any) -> ApprovalDaemon:
    cfg = Config(**{"approval_timeout_sec": 15.0, **cfg_kwargs})
    return ApprovalDaemon(cfg, socket_path=tmp / "ipc" / "tp.sock",
                          audit=AuditLog(tmp / "audit" / "audit.jsonl", max_bytes=cfg.audit_max_bytes))


@pytest.fixture
def daemon(short_tmp: Path):
    d = make_daemon(short_tmp)
    d.start()
    yield d
    d.stop()


def req(cmd: str = "echo hi", **kw: Any) -> RemediationRequest:
    return RemediationRequest(diagnosis=kw.pop("diagnosis", "test"), commands=[cmd], **kw)


async def raw_conn(path: Path):
    return await asyncio.open_unix_connection(str(path))


async def send_raw(writer: asyncio.StreamWriter, data: bytes) -> None:
    writer.write(data)
    await writer.drain()


async def read_msg(reader: asyncio.StreamReader, timeout: float = 5) -> dict:
    return decode_message(await asyncio.wait_for(reader.readline(), timeout))


def audit_events(d: ApprovalDaemon) -> list[str]:
    return [e["event"] for e in d.audit.iter_entries()]


# --------------------------------------------------------------------------- #
# Socket security
# --------------------------------------------------------------------------- #


def test_socket_is_0600_in_private_dir(daemon: ApprovalDaemon) -> None:
    st = os.lstat(daemon.socket_path)
    assert stat.S_ISSOCK(st.st_mode)
    assert stat.S_IMODE(st.st_mode) == 0o600
    assert stat.S_IMODE(os.lstat(daemon.socket_path.parent).st_mode) == 0o700
    verify_socket_file(daemon.socket_path)  # client-side check passes


def test_socket_removed_on_stop(short_tmp: Path) -> None:
    d = make_daemon(short_tmp)
    d.start()
    path = d.socket_path
    d.stop()
    assert not path.exists()


def test_refuses_shared_or_foreign_directory(short_tmp: Path) -> None:
    shared = short_tmp / "shared"
    shared.mkdir(mode=0o755)
    shared.chmod(0o755)
    with pytest.raises(PermissionError, match="mode 0700"):
        ensure_socket_dir(shared / "tp.sock")
    link = short_tmp / "link"
    private = short_tmp / "private"
    private.mkdir(mode=0o700)
    link.symlink_to(private, target_is_directory=True)
    with pytest.raises(PermissionError):
        ensure_socket_dir(link / "tp.sock")  # a symlinked dir is not trusted


def test_client_rejects_insecure_socket_file(short_tmp: Path) -> None:
    path = short_tmp / "loose.sock"
    s = socket.socket(socket.AF_UNIX)
    s.bind(str(path))
    os.chmod(path, 0o666)
    try:
        with pytest.raises(PermissionError, match="insecure mode"):
            verify_socket_file(path)
    finally:
        s.close()
    plain = short_tmp / "plain"
    plain.write_text("")
    with pytest.raises(PermissionError, match="not a socket"):
        verify_socket_file(plain)


def test_default_socket_path(monkeypatch: pytest.MonkeyPatch, short_tmp: Path) -> None:
    runtime = short_tmp / "runtime"
    runtime.mkdir(mode=0o700)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime))
    assert default_socket_path() == runtime / "tuxpilot.sock"
    runtime.chmod(0o755)  # not private -> private /tmp fallback directory
    assert default_socket_path() == Path(f"/tmp/tuxpilot-{os.getuid()}/tuxpilot.sock")
    monkeypatch.delenv("XDG_RUNTIME_DIR")
    assert default_socket_path().parent == Path(f"/tmp/tuxpilot-{os.getuid()}")
    monkeypatch.setenv("TUXPILOT_SOCKET", "/x/y.sock")
    assert default_socket_path() == Path("/x/y.sock")


async def test_peer_uid_mismatch_is_rejected(short_tmp: Path) -> None:
    d = ApprovalDaemon(Config(), socket_path=short_tmp / "ipc" / "tp.sock",
                       audit=AuditLog(short_tmp / "audit.jsonl"), expected_uid=os.getuid() + 4242)
    d.start()
    try:
        reader, writer = await raw_conn(d.socket_path)
        msg = await read_msg(reader)
        assert msg["type"] == "error" and msg["error"] == "permission denied"
        writer.close()
        result = await send_proposal(req(), d.socket_path, timeout=5)
        assert result.status == "error"
        assert len(d.tracker) == 0
        assert "peer_rejected" in audit_events(d)
    finally:
        d.stop()


def test_stale_socket_is_replaced_and_live_daemon_is_not(short_tmp: Path) -> None:
    path = short_tmp / "ipc" / "tp.sock"
    ensure_socket_dir(path)
    stale = socket.socket(socket.AF_UNIX)
    stale.bind(str(path))
    stale.close()  # file remains, nobody listening
    d = make_daemon(short_tmp)
    d.start()
    try:
        with pytest.raises(DaemonAlreadyRunning):
            bind_private_socket(path)
        with pytest.raises(DaemonAlreadyRunning):
            make_daemon(short_tmp).start()
    finally:
        d.stop()


# --------------------------------------------------------------------------- #
# Protocol handling
# --------------------------------------------------------------------------- #


async def test_ping_and_protocol_errors_keep_connection_usable(daemon: ApprovalDaemon) -> None:
    reader, writer = await raw_conn(daemon.socket_path)
    await send_raw(writer, encode_message("ping"))
    pong = await read_msg(reader)
    assert pong["type"] == "pong" and pong["protocol_version"] == PROTOCOL_VERSION

    await send_raw(writer, b"this is not json\n")
    assert (await read_msg(reader))["type"] == "error"
    await send_raw(writer, json.dumps({"protocol_version": 99, "type": "ping"}).encode() + b"\n")
    err = await read_msg(reader)
    assert err["type"] == "error" and "protocol_version" in err["error"]
    await send_raw(writer, encode_message("propose", request={"commands": ["echo"]}))
    err = await read_msg(reader)
    assert err["type"] == "error" and "invalid proposal" in err["error"]
    await send_raw(writer, encode_message("frobnicate"))
    assert "unknown message type" in (await read_msg(reader))["error"]

    await send_raw(writer, encode_message("ping"))
    assert (await read_msg(reader))["type"] == "pong"
    writer.close()


def test_request_schema_validation() -> None:
    with pytest.raises(ProtocolError):
        RemediationRequest.from_dict({"diagnosis": "x", "commands": ["a"], "request_id": "not-a-uuid"})
    with pytest.raises(ProtocolError):
        RemediationRequest.from_dict({"diagnosis": "x", "commands": "rm"})
    with pytest.raises(ProtocolError):
        RemediationRequest.from_dict({"diagnosis": "x", "commands": ["a"], "risk_level": "TRIVIAL"})
    with pytest.raises(ProtocolError, match="unknown"):
        RemediationRequest.from_dict({"diagnosis": "x", "commands": ["a"], "evil": 1})
    # Daemon-computed fields supplied by a client are ignored, never trusted.
    r = RemediationRequest.from_dict({"diagnosis": "x", "commands": ["a"],
                                      "assessed_risk": {"level": "LOW"}, "sudo_stripped": True})
    assert r.assessed_risk is None and r.sudo_stripped is False
    with pytest.raises(ProtocolError):
        decode_message(b"[1,2]")


async def test_blocked_commands_never_reach_the_human(daemon: ApprovalDaemon) -> None:
    human = Human(daemon)
    reader, writer = await raw_conn(daemon.socket_path)  # bypasses the MCP-side check
    await send_raw(writer, encode_message("propose", request=req("rm -rf / --no-preserve-root",
                                                                  risk_level="LOW").to_dict()))
    msg = await read_msg(reader)
    assert msg["type"] == "result" and msg["result"]["status"] == "blocked"
    assert human.added.empty()
    assert "blocked" in audit_events(daemon)
    writer.close()


async def test_duplicate_request_id_rejected(daemon: ApprovalDaemon) -> None:
    human = Human(daemon)
    r = req()
    reader, writer = await raw_conn(daemon.socket_path)
    await send_raw(writer, encode_message("propose", request=r.to_dict()))
    assert (await read_msg(reader))["type"] == "ack"
    await send_raw(writer, encode_message("propose", request=r.to_dict()))
    err = await read_msg(reader)
    assert err["type"] == "error" and "duplicate" in err["error"]
    human.next_request()
    daemon.reject(r.request_id)
    assert (await read_msg(reader))["result"]["status"] == "rejected"
    writer.close()


# --------------------------------------------------------------------------- #
# Concurrency
# --------------------------------------------------------------------------- #


async def test_concurrent_requests_resolve_independently(daemon: ApprovalDaemon) -> None:
    n = 24
    human = Human(daemon)
    requests = [req(f"echo req-{i}", diagnosis=f"problem {i}") for i in range(n)]
    index = {r.request_id: i for i, r in enumerate(requests)}

    def decide() -> None:
        seen = [human.next_request(10) for _ in range(n)]
        assert len({r.request_id for r in seen}) == n
        random.Random(1234).shuffle(seen)
        threads = []
        for r in seen:
            i = index[r.request_id]
            if i % 2 == 0:
                threads.append(daemon.approve(r.request_id))
            else:
                assert daemon.reject(r.request_id, feedback=f"no thanks {i}")
        for t in threads:
            t.join(10)

    decider = threading.Thread(target=decide)
    decider.start()
    results = await asyncio.wait_for(
        asyncio.gather(*(send_proposal(r, daemon.socket_path, timeout=30) for r in requests)), 30)
    decider.join(10)

    for r, res in zip(requests, results, strict=True):
        i = index[r.request_id]
        assert res.request_id == r.request_id
        if i % 2 == 0:
            assert res.status == "approved" and res.exit_code == 0, res
            assert res.stdout == f"req-{i}\n"
        else:
            assert res.status == "rejected" and res.feedback == f"no thanks {i}"
            assert res.exit_code is None
    assert len(daemon.tracker) == 0
    events = audit_events(daemon)
    assert events.count("proposed") == n and events.count("executed") == n // 2
    assert events.count("rejected") == n // 2


async def test_many_clients_on_one_connection_and_separate_connections(daemon: ApprovalDaemon) -> None:
    """Several proposals multiplexed on ONE connection are tracked independently."""
    human = Human(daemon)
    reader, writer = await raw_conn(daemon.socket_path)
    rs = [req(f"echo multi-{i}") for i in range(5)]
    for r in rs:
        await send_raw(writer, encode_message("propose", request=r.to_dict()))
    got = [human.next_request() for _ in rs]
    for r in reversed(got):
        daemon.reject(r.request_id, feedback=r.commands[0])
    results = {}
    while len(results) < len(rs):
        msg = await read_msg(reader)
        if msg["type"] == "result":
            results[msg["result"]["request_id"]] = msg["result"]
    for r in rs:
        assert results[r.request_id]["feedback"] == r.commands[0]
    writer.close()


def test_tracker_is_thread_safe_and_first_resolution_wins() -> None:
    from tuxpilot.protocol import RemediationResult

    tracker = RequestTracker()
    requests = [req() for _ in range(200)]
    futures = [tracker.register(r) for r in requests]
    wins = []
    lock = threading.Lock()

    def resolver(status: str) -> None:
        for r in requests:
            if tracker.resolve(r.request_id, RemediationResult(request_id=r.request_id, status=status)):
                with lock:
                    wins.append(r.request_id)

    threads = [threading.Thread(target=resolver, args=(s,)) for s in ("approved", "rejected", "timeout", "cancelled")]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(wins) == len(set(wins)) == 200
    assert all(f.done() for f in futures) and len(tracker) == 0


# --------------------------------------------------------------------------- #
# Timeouts & cancellation
# --------------------------------------------------------------------------- #


async def test_approval_timeout(short_tmp: Path) -> None:
    d = make_daemon(short_tmp, approval_timeout_sec=0.4)
    d.start()
    try:
        human = Human(d)
        started = time.monotonic()
        result = await send_proposal(req(), d.socket_path, timeout=10)
        assert result.status == "timeout" and time.monotonic() - started < 5
        rid, removed = human.removed.get(timeout=2)
        assert rid == result.request_id and removed.status == "timeout"
        assert len(d.tracker) == 0 and "timeout" in audit_events(d)
        with pytest.raises(KeyError):
            d.approve(result.request_id)  # too late: nothing runs
    finally:
        d.stop()


async def test_client_disconnect_withdraws_request(daemon: ApprovalDaemon) -> None:
    human = Human(daemon)
    r = req()
    reader, writer = await raw_conn(daemon.socket_path)
    await send_raw(writer, encode_message("propose", request=r.to_dict()))
    assert (await read_msg(reader))["type"] == "ack"
    human.next_request()
    writer.close()
    await writer.wait_closed()
    rid, removed = await asyncio.to_thread(human.removed.get, True, 5)
    assert rid == r.request_id and removed.status == "cancelled"
    assert len(daemon.tracker) == 0 and "cancelled" in audit_events(daemon)


async def test_mcp_side_cancellation_sends_cancel(daemon: ApprovalDaemon) -> None:
    human = Human(daemon)
    r = req()
    task = asyncio.create_task(send_proposal(r, daemon.socket_path, timeout=30))
    await asyncio.to_thread(human.next_request)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    rid, removed = await asyncio.to_thread(human.removed.get, True, 5)
    assert rid == r.request_id and removed.status == "cancelled"


async def test_explicit_cancel_message(daemon: ApprovalDaemon) -> None:
    human = Human(daemon)
    r = req()
    reader, writer = await raw_conn(daemon.socket_path)
    await send_raw(writer, encode_message("propose", request=r.to_dict()))
    await read_msg(reader)
    human.next_request()
    await send_raw(writer, encode_message("cancel", request_id=r.request_id))
    msg = await read_msg(reader)
    assert msg["type"] == "result" and msg["result"]["status"] == "cancelled"
    # Unknown / foreign request ids cannot be cancelled.
    await send_raw(writer, encode_message("cancel", request_id="00000000-0000-4000-8000-000000000000"))
    assert (await read_msg(reader))["type"] == "error"
    writer.close()


async def test_running_request_is_not_cancelled_by_disconnect(daemon: ApprovalDaemon) -> None:
    human = Human(daemon)
    r = req("sleep 0.5; echo finished")
    reader, writer = await raw_conn(daemon.socket_path)
    await send_raw(writer, encode_message("propose", request=r.to_dict()))
    await read_msg(reader)
    human.next_request()
    done = threading.Event()
    results = []
    daemon.approve(r.request_id, on_done=lambda res: (results.append(res), done.set()))
    writer.close()
    assert await asyncio.to_thread(done.wait, 5)
    assert results[0].status == "approved" and results[0].stdout == "finished\n"


async def test_stop_cancels_pending(short_tmp: Path) -> None:
    d = make_daemon(short_tmp)
    d.start()
    human = Human(d)
    task = asyncio.create_task(send_proposal(req(), d.socket_path, timeout=30))
    await asyncio.to_thread(human.next_request)
    await asyncio.to_thread(d.stop)
    result = await asyncio.wait_for(task, 5)
    assert result.status in ("cancelled", "error")
    assert "cancelled" in audit_events(d)  # shutdown cancellations are audited


async def test_execution_is_audited_even_if_daemon_stops_mid_run(short_tmp: Path) -> None:
    d = make_daemon(short_tmp)
    d.start()
    human = Human(d)
    task = asyncio.create_task(send_proposal(req("sleep 0.4; echo late"), d.socket_path, timeout=30))
    pending = await asyncio.to_thread(human.next_request)
    worker = d.approve(pending.request_id)
    await asyncio.to_thread(d.stop)
    result = await asyncio.wait_for(task, 5)
    assert result.status in ("cancelled", "error")
    await asyncio.to_thread(worker.join, 5)
    executed = [e for e in d.audit.iter_entries() if e["event"] == "executed"]
    assert executed and executed[0]["stdout"] == "late\n"


# --------------------------------------------------------------------------- #
# Approval, editing and the set -e runner
# --------------------------------------------------------------------------- #


async def test_edited_commands_are_executed_and_flagged(daemon: ApprovalDaemon) -> None:
    human = Human(daemon)
    r = req("echo original")
    task = asyncio.create_task(send_proposal(r, daemon.socket_path, timeout=30))
    pending = await asyncio.to_thread(human.next_request)
    daemon.approve(pending.request_id, commands=["echo edited by human"])
    result = await asyncio.wait_for(task, 10)
    assert result.status == "approved" and result.edited is True
    assert result.stdout == "edited by human\n"
    assert result.executed_commands == ["echo edited by human"]


async def test_edit_into_blocked_command_is_refused(daemon: ApprovalDaemon) -> None:
    human = Human(daemon)
    r = req("echo fine")
    task = asyncio.create_task(send_proposal(r, daemon.socket_path, timeout=30))
    await asyncio.to_thread(human.next_request)
    with pytest.raises(CommandBlocked):
        daemon.approve(r.request_id, commands=["echo fine\nmkfs.ext4 /dev/sda"])
    assert daemon.get_request(r.request_id) is not None  # still pending, nothing ran
    with pytest.raises(ValueError):
        daemon.approve(r.request_id, commands=["   "])
    daemon.reject(r.request_id, "changed my mind")
    result = await asyncio.wait_for(task, 5)
    assert result.status == "rejected" and result.feedback == "changed my mind"


async def test_double_approve_is_refused(daemon: ApprovalDaemon) -> None:
    human = Human(daemon)
    r = req("sleep 0.3")
    task = asyncio.create_task(send_proposal(r, daemon.socket_path, timeout=30))
    await asyncio.to_thread(human.next_request)
    daemon.approve(r.request_id)
    with pytest.raises((RuntimeError, KeyError)):
        daemon.approve(r.request_id)
    assert not daemon.reject(r.request_id)  # cannot reject a running request
    assert (await asyncio.wait_for(task, 5)).status == "approved"


async def test_sudo_is_stripped_and_root_forced(daemon: ApprovalDaemon) -> None:
    human = Human(daemon)
    r = req("sudo systemctl restart cups", risk_level="LOW", requires_root=False)
    task = asyncio.create_task(send_proposal(r, daemon.socket_path, timeout=30))
    pending = await asyncio.to_thread(human.next_request)
    assert pending.commands == ["systemctl restart cups"]
    assert pending.requires_root is True and pending.sudo_stripped is True
    assert pending.assessed_risk["level"] == "MEDIUM"  # raised above the LLM's LOW
    daemon.reject(pending.request_id)
    await task


def test_build_script_and_argv_match_spec() -> None:
    script = build_script(["echo a", "echo b"])
    assert script == "set -e\necho a\necho b"
    assert build_argv(script, False) == ["/bin/sh", "-c", script]
    assert build_argv(script, True) == [
        "pkexec", "/usr/bin/env",
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "/bin/sh", "-c", script,
    ]
    assert SAFE_PATH.startswith("PATH=")


def test_set_e_aborts_on_first_failure() -> None:
    out = run_script(["echo first", "false", "echo never"], as_root=False)
    assert out["exit_code"] == 1
    assert out["stdout"] == "first\n"


def test_output_is_streamed_in_order() -> None:
    chunks: list[tuple[str, str]] = []
    out = run_script(["echo one", "echo two >&2", "echo three"], as_root=False,
                     on_output=lambda s, t: chunks.append((s, t)))
    assert out["exit_code"] == 0
    assert [t for s, t in chunks if s == "stdout"] == ["one\n", "three\n"]
    assert ("stderr", "two\n") in chunks


def test_execution_timeout_kills_script() -> None:
    started = time.monotonic()
    out = run_script(["sleep 10"], as_root=False, timeout=0.3)
    assert time.monotonic() - started < 5
    assert "timed out" in out["message"] and out["exit_code"] != 0


def test_execution_output_truncated_for_llm() -> None:
    out = run_script(["seq 1 100000"], as_root=False, max_bytes=4096, max_lines=50)
    assert out["truncated"] and out["stdout"].endswith("100000\n")
    assert len(out["stdout"].splitlines()) <= 50


# --------------------------------------------------------------------------- #
# Audit log
# --------------------------------------------------------------------------- #


def test_audit_log_permissions_rotation_and_retention(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit" / "audit.jsonl", max_bytes=4096, retention_days=1)
    for i in range(200):
        log.append("proposed", request_id=f"r{i}", commands=["echo " + "x" * 50])
    assert stat.S_IMODE(os.stat(log.path).st_mode) == 0o600
    rotated = log.rotated_files()
    assert rotated, "log never rotated"
    assert log.path.stat().st_size < 4096 + 1024
    old = rotated[0]
    os.utime(old, (time.time() - 3 * 86400,) * 2)
    removed = log.prune()
    assert old in removed and not old.exists()
    recent = log.recent(5)
    assert len(recent) == 5 and recent[-1]["request_id"] == "r199"
    assert all("ts" in e for e in recent)


def test_running_request_cannot_be_rejected_or_timed_out() -> None:
    from tuxpilot.protocol import RemediationResult

    tracker = RequestTracker()
    r = req()
    fut = tracker.register(r)
    assert tracker.mark_running(r.request_id)
    assert not tracker.mark_running(r.request_id)  # second approve loses
    for status in ("rejected", "timeout", "cancelled"):
        assert not tracker.resolve_if_idle(r.request_id, RemediationResult(r.request_id, status))
    assert not fut.done()
    assert tracker.resolve(r.request_id, RemediationResult(r.request_id, "approved", exit_code=0))
    assert fut.result().status == "approved"


def test_reject_and_approve_race_has_exactly_one_winner() -> None:
    from tuxpilot.protocol import RemediationResult

    for _ in range(300):
        tracker = RequestTracker()
        r = req()
        tracker.register(r)
        outcomes: list[str] = []
        barrier = threading.Barrier(2)

        def approve(r: RemediationRequest = r, tracker: RequestTracker = tracker,
                    outcomes: list[str] = outcomes, barrier: threading.Barrier = barrier) -> None:
            barrier.wait()
            if tracker.mark_running(r.request_id):
                outcomes.append("ran")

        def reject(r: RemediationRequest = r, tracker: RequestTracker = tracker,
                   outcomes: list[str] = outcomes, barrier: threading.Barrier = barrier) -> None:
            barrier.wait()
            if tracker.resolve_if_idle(r.request_id, RemediationResult(r.request_id, "rejected")):
                outcomes.append("rejected")

        threads = [threading.Thread(target=approve), threading.Thread(target=reject)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert len(outcomes) == 1, outcomes

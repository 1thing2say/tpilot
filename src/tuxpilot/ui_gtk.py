"""``tuxpilot-ui``: GTK4 + Libadwaita approval daemon with a queued review window.

Threading (see README "Threading model"):
* ``Adw.Application`` runs on the main thread and is kept alive with ``hold()``.
* ``ApprovalDaemon`` runs its asyncio Unix-socket server in a background thread.
* Every cross-thread UI update goes through ``GLib.idle_add``.
No GLib asyncio event-loop policy is used.
"""

from __future__ import annotations

import argparse
import logging
import signal
import sys
import threading
from dataclasses import dataclass, field
from typing import Any

try:
    import gi

    gi.require_version("Gtk", "4.0")
    gi.require_version("Adw", "1")
    from gi.repository import Adw, Gio, GLib, Gtk  # noqa: E402

    _GTK_ERROR: Exception | None = None
except (ImportError, ValueError) as _exc:  # pragma: no cover - depends on system packages
    Adw = Gio = GLib = Gtk = None  # type: ignore[assignment]
    _GTK_ERROR = _exc

from tuxpilot.config import Config, load_config
from tuxpilot.daemon import ApprovalDaemon, CommandBlocked, DaemonAlreadyRunning
from tuxpilot.protocol import RemediationRequest, RemediationResult

log = logging.getLogger("tuxpilot.ui")

APP_ID = "org.tuxpilot.UI"
APPROVE_ARM_DELAY_MS = 900  # anti-misclick: Approve is inert briefly after the view changes

CSS = b"""
.tp-badge { border-radius: 999px; padding: 2px 12px; font-weight: 800; font-size: 0.85em; }
.tp-risk-low { background-color: alpha(@success_color, 0.18); color: @success_color; }
.tp-risk-medium { background-color: alpha(@warning_color, 0.22); color: @warning_color; }
.tp-risk-high, .tp-risk-blocked { background-color: alpha(@error_color, 0.20); color: @error_color; }
.tp-root { background-color: @error_color; color: white; }
.tp-card { padding: 14px 16px; }
.tp-cmd { font-family: monospace; padding: 10px; }
.tp-terminal { font-family: monospace; padding: 8px; }
.tp-queuebar { padding: 6px 12px; }
"""


@dataclass
class ItemState:
    request: RemediationRequest
    cmd_buffer: Any
    out_buffer: Any
    status: str = "pending"  # pending | running | done
    result: RemediationResult | None = None
    pending_output: list[tuple[str, str]] = field(default_factory=list)
    flush_scheduled: bool = False
    lock: threading.Lock = field(default_factory=threading.Lock)


def _label(text: str = "", *, css: tuple[str, ...] = (), wrap: bool = False, xalign: float = 0.0,
           selectable: bool = False) -> Any:
    lbl = Gtk.Label(label=text, xalign=xalign)
    lbl.set_wrap(wrap)
    if wrap:
        lbl.set_wrap_mode(2)  # Pango.WrapMode.WORD_CHAR
    lbl.set_selectable(selectable)
    for c in css:
        lbl.add_css_class(c)
    return lbl


class ApprovalWindow(Adw.ApplicationWindow if Adw else object):  # type: ignore[misc]
    def __init__(self, app: TuxPilotApp) -> None:
        super().__init__(application=app, title="TuxPilot")
        self.app = app
        self.items: dict[str, ItemState] = {}
        self.queue: list[str] = []
        self.current: str | None = None
        self._preview_source: int | None = None
        self.set_default_size(820, 760)
        self.connect("close-request", self._on_close_request)
        self._build()
        self._refresh_view()

    # ------------------------------------------------------------------ UI --

    def _build(self) -> None:
        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        header = Adw.HeaderBar()
        self.stack = Adw.ViewStack()
        switcher = Adw.ViewSwitcher(stack=self.stack)
        switcher.set_policy(Adw.ViewSwitcherPolicy.WIDE)
        header.set_title_widget(switcher)
        root.append(header)

        self.toasts = Adw.ToastOverlay()
        self.toasts.set_child(self.stack)
        self.toasts.set_vexpand(True)
        root.append(self.toasts)
        self.set_content(root)

        self.req_page = self.stack.add_titled_with_icon(
            self._build_requests_page(), "requests", "Requests", "dialog-warning-symbolic")
        self.hist_page = self.stack.add_titled_with_icon(
            self._build_history_page(), "history", "History", "document-open-recent-symbolic")
        self.stack.connect("notify::visible-child-name", self._on_page_changed)

    def _build_requests_page(self) -> Any:
        self.req_stack = Gtk.Stack()
        empty = Adw.StatusPage(
            icon_name="emblem-ok-symbolic",
            title="No pending requests",
            description="When your AI assistant proposes a fix, it appears here for you to review.\n"
                        "Nothing ever runs without your approval.",
        )
        self.req_stack.add_named(empty, "empty")

        content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)

        # Queue bar: "Request 1 of 3 · 2 pending"
        qbar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        qbar.add_css_class("tp-queuebar")
        qbar.add_css_class("toolbar")
        self.prev_btn = Gtk.Button(icon_name="go-previous-symbolic", tooltip_text="Previous request")
        self.next_btn = Gtk.Button(icon_name="go-next-symbolic", tooltip_text="Next request")
        self.prev_btn.connect("clicked", lambda *_: self._step(-1))
        self.next_btn.connect("clicked", lambda *_: self._step(1))
        self.queue_label = _label("", css=("heading",), xalign=0.5)
        self.queue_label.set_hexpand(True)
        qbar.append(self.prev_btn)
        qbar.append(self.queue_label)
        qbar.append(self.next_btn)
        content.append(qbar)
        content.append(Gtk.Separator())

        scroller = Gtk.ScrolledWindow(vexpand=True, hscrollbar_policy=Gtk.PolicyType.NEVER)
        clamp = Adw.Clamp(maximum_size=900, tightening_threshold=600)
        body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14,
                       margin_top=18, margin_bottom=18, margin_start=18, margin_end=18)
        clamp.set_child(body)
        scroller.set_child(clamp)
        content.append(scroller)

        # Badges row
        badges = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.risk_badge = _label("", css=("tp-badge",))
        self.root_pill = _label("ROOT REQUIRED", css=("tp-badge", "tp-root"))
        self.meta_label = _label("", css=("dim-label", "caption"), xalign=1.0)
        self.meta_label.set_hexpand(True)
        badges.append(self.risk_badge)
        badges.append(self.root_pill)
        badges.append(self.meta_label)
        body.append(badges)

        self.assess_note = _label("", css=("dim-label",), wrap=True)
        body.append(self.assess_note)

        # Diagnosis card
        diag_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        diag_card.add_css_class("card")
        diag_card.add_css_class("tp-card")
        diag_card.append(_label("Diagnosis", css=("heading",)))
        self.diag_label = _label("", wrap=True, selectable=True)
        diag_card.append(self.diag_label)
        self.reason_label = _label("", css=("dim-label",), wrap=True, selectable=True)
        diag_card.append(self.reason_label)
        body.append(diag_card)

        # Commands editor
        cmd_head = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        cmd_head.append(_label("Commands", css=("heading",)))
        hint = _label("editable · runs with set -e (stops at the first failing line)", css=("dim-label", "caption"))
        hint.set_hexpand(True)
        cmd_head.append(hint)
        body.append(cmd_head)
        self.cmd_view = Gtk.TextView(monospace=True, wrap_mode=Gtk.WrapMode.WORD_CHAR,
                                     top_margin=10, bottom_margin=10, left_margin=10, right_margin=10)
        self.cmd_view.add_css_class("tp-cmd")
        cmd_scroll = Gtk.ScrolledWindow(min_content_height=110, max_content_height=320,
                                        propagate_natural_height=True)
        cmd_scroll.set_child(self.cmd_view)
        cmd_frame = Gtk.Frame()
        cmd_frame.set_child(cmd_scroll)
        body.append(cmd_frame)
        self.edit_note = _label("", css=("caption",), wrap=True)
        body.append(self.edit_note)

        root_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        self.root_switch = Gtk.Switch(valign=Gtk.Align.CENTER)
        self.root_switch.connect("notify::active", self._on_root_toggled)
        root_row.append(self.root_switch)
        root_row.append(_label("Run as root (polkit / pkexec password prompt)"))
        body.append(root_row)

        # Rollback plan
        self.rollback_exp = Gtk.Expander(label="Rollback plan")
        self.rollback_label = _label("", wrap=True, selectable=True)
        self.rollback_label.set_margin_top(6)
        self.rollback_exp.set_child(self.rollback_label)
        body.append(self.rollback_exp)

        # Terminal output drawer
        self.output_exp = Gtk.Expander(label="Terminal output")
        out_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6, margin_top=6)
        self.status_label = _label("", css=("heading",), wrap=True)
        out_box.append(self.status_label)
        self.out_view = Gtk.TextView(monospace=True, editable=False, cursor_visible=False,
                                     wrap_mode=Gtk.WrapMode.WORD_CHAR)
        self.out_view.add_css_class("tp-terminal")
        self.out_scroll = Gtk.ScrolledWindow(min_content_height=180, vexpand=False)
        self.out_scroll.set_child(self.out_view)
        out_frame = Gtk.Frame()
        out_frame.set_child(self.out_scroll)
        out_box.append(out_frame)
        self.output_exp.set_child(out_box)
        body.append(self.output_exp)

        # Action bar
        actions = Gtk.ActionBar()
        self.reject_btn = Gtk.Button(label="Reject")
        self.reject_btn.connect("clicked", self._on_reject_clicked)
        actions.pack_start(self.reject_btn)
        self.approve_btn = Gtk.Button(label="Approve & Run")
        self.approve_btn.connect("clicked", self._on_approve_clicked)
        self.dismiss_btn = Gtk.Button(label="Dismiss")
        self.dismiss_btn.connect("clicked", self._on_dismiss_clicked)
        self.spinner = Gtk.Spinner()
        actions.pack_end(self.approve_btn)
        actions.pack_end(self.dismiss_btn)
        actions.pack_end(self.spinner)
        content.append(actions)

        self.req_stack.add_named(content, "content")
        return self.req_stack

    def _build_history_page(self) -> Any:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        bar.add_css_class("toolbar")
        path_lbl = _label(str(self.app.daemon.audit.path), css=("dim-label", "caption"))
        path_lbl.set_hexpand(True)
        path_lbl.set_ellipsize(3)  # END
        refresh = Gtk.Button(icon_name="view-refresh-symbolic", tooltip_text="Reload audit log")
        refresh.connect("clicked", lambda *_: self.reload_history())
        bar.append(path_lbl)
        bar.append(refresh)
        box.append(bar)
        scroller = Gtk.ScrolledWindow(vexpand=True, hscrollbar_policy=Gtk.PolicyType.NEVER)
        clamp = Adw.Clamp(maximum_size=900)
        self.history_list = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE,
                                        margin_top=12, margin_bottom=12, margin_start=12, margin_end=12)
        self.history_list.add_css_class("boxed-list")
        clamp.set_child(self.history_list)
        scroller.set_child(clamp)
        box.append(scroller)
        return box

    # ------------------------------------------------------------- queue ----

    def add_request(self, request: RemediationRequest) -> None:
        cmd_buffer = Gtk.TextBuffer()
        cmd_buffer.set_text("\n".join(request.commands))
        cmd_buffer.connect("changed", lambda *_: self._schedule_preview())
        out_buffer = Gtk.TextBuffer()
        out_buffer.create_tag("stderr", foreground="#e01b24")
        out_buffer.create_tag("meta", foreground="#9a9996")
        self.items[request.request_id] = ItemState(request, cmd_buffer, out_buffer)
        self.queue.append(request.request_id)
        # Never swap the request under the user's cursor while they review one.
        if self.current is None or self.items[self.current].status == "done":
            self._show(request.request_id)
        self._refresh_view()

    def request_removed(self, request_id: str, result: RemediationResult) -> None:
        item = self.items.get(request_id)
        if item is None or item.status != "pending":
            return  # running/done items are finalised by on_done
        self._drop(request_id)
        if result.status in ("timeout", "cancelled"):
            self.toasts.add_toast(Adw.Toast(title=f"Request withdrawn: {result.message or result.status}", timeout=6))

    def _drop(self, request_id: str) -> None:
        if request_id in self.queue:
            idx = self.queue.index(request_id)
            self.queue.remove(request_id)
            self.items.pop(request_id, None)
            if self.current == request_id:
                self.current = None
                if self.queue:
                    pending = [r for r in self.queue if self.items[r].status == "pending"]
                    self._show(pending[0] if pending else self.queue[min(idx, len(self.queue) - 1)])
        self._refresh_view()

    def pending_count(self) -> int:
        return sum(1 for r in self.queue if self.items[r].status == "pending")

    def _step(self, delta: int) -> None:
        if not self.queue or self.current not in self.queue:
            return
        idx = (self.queue.index(self.current) + delta) % len(self.queue)
        self._show(self.queue[idx])

    def _show(self, request_id: str) -> None:
        self.current = request_id
        item = self.items[request_id]
        req = item.request
        risk = req.assessed_risk or {"level": req.risk_level, "reasons": [], "needs_root": req.requires_root}
        level = risk.get("level", req.risk_level)
        self.risk_badge.set_label(f"{level} RISK")
        for c in ("tp-risk-low", "tp-risk-medium", "tp-risk-high", "tp-risk-blocked"):
            self.risk_badge.remove_css_class(c)
        self.risk_badge.add_css_class(f"tp-risk-{level.lower()}")
        self.meta_label.set_label(f"{req.client} · id {req.request_id[:8]}")
        notes = []
        if level != req.risk_level:
            notes.append(f"The assistant rated this {req.risk_level}; TuxPilot's own analysis rates it {level}.")
        if risk.get("reasons"):
            notes.append("Why: " + "; ".join(risk["reasons"]))
        if req.sudo_stripped:
            notes.append("A leading 'sudo' was removed; elevation happens via pkexec instead.")
        self.assess_note.set_label("\n".join(notes))
        self.assess_note.set_visible(bool(notes))
        self.diag_label.set_label(req.diagnosis)
        self.reason_label.set_label(req.reasoning or "")
        self.reason_label.set_visible(bool(req.reasoning))
        self.cmd_view.set_buffer(item.cmd_buffer)
        self.root_switch.set_active(bool(req.requires_root))
        self.root_pill.set_visible(bool(req.requires_root))
        self.rollback_label.set_label(req.rollback_plan or "")
        self.rollback_exp.set_visible(bool(req.rollback_plan))
        self.out_view.set_buffer(item.out_buffer)
        self.output_exp.set_expanded(item.status != "pending")
        self._update_status(item)
        self._update_edit_note()
        self._update_buttons(arm_delay=True)
        self._refresh_view()

    def _refresh_view(self) -> None:
        n_pending = self.pending_count()
        self.req_page.set_badge_number(n_pending)
        self.req_page.set_needs_attention(n_pending > 0)
        if not self.queue:
            self.req_stack.set_visible_child_name("empty")
            self.set_title("TuxPilot")
            return
        self.req_stack.set_visible_child_name("content")
        pos = self.queue.index(self.current) + 1 if self.current in self.queue else 0
        self.queue_label.set_label(f"Request {pos} of {len(self.queue)} · {n_pending} pending")
        self.prev_btn.set_sensitive(len(self.queue) > 1)
        self.next_btn.set_sensitive(len(self.queue) > 1)
        self.set_title(f"TuxPilot ({n_pending} pending)" if n_pending else "TuxPilot")

    def _update_buttons(self, arm_delay: bool = False) -> None:
        item = self.items.get(self.current) if self.current else None
        pending = item is not None and item.status == "pending"
        running = item is not None and item.status == "running"
        done = item is not None and item.status == "done"
        self.approve_btn.set_visible(not done)
        self.reject_btn.set_visible(not done)
        self.dismiss_btn.set_visible(done)
        self.reject_btn.set_sensitive(pending)
        self.cmd_view.set_editable(pending)
        self.root_switch.set_sensitive(pending)
        self.spinner.set_spinning(running)
        level = (item.request.assessed_risk or {}).get("level") if item else None
        for c in ("suggested-action", "destructive-action"):
            self.approve_btn.remove_css_class(c)
        self.approve_btn.add_css_class("destructive-action" if level == "HIGH" else "suggested-action")
        if pending and arm_delay:
            self.approve_btn.set_sensitive(False)
            rid = self.current

            def arm() -> bool:
                if self.current == rid and rid in self.items and self.items[rid].status == "pending":
                    self.approve_btn.set_sensitive(True)
                return False

            GLib.timeout_add(APPROVE_ARM_DELAY_MS, arm)
        else:
            self.approve_btn.set_sensitive(pending and not arm_delay)

    def _update_status(self, item: ItemState) -> None:
        if item.status == "pending":
            self.status_label.set_label("")
            self.status_label.set_visible(False)
            return
        self.status_label.set_visible(True)
        if item.status == "running":
            self.status_label.set_label("Running…" + (" (as root)" if self.root_switch.get_active() else ""))
            return
        res = item.result
        if res is None:
            return
        if res.status == "approved" and res.exit_code == 0:
            text = f"✔ Completed successfully (exit 0) in {res.duration_sec or 0:.1f}s"
        elif res.status == "approved":
            text = f"✘ Failed with exit code {res.exit_code}"
        else:
            text = f"✘ {res.status}"
        if res.message:
            text += f"\n{res.message}"
        if res.truncated:
            text += "\n(output sent back to the assistant was truncated)"
        self.status_label.set_label(text)

    def _on_root_toggled(self, *_: Any) -> None:
        # The pill shows what will actually happen when the user clicks Approve.
        self.root_pill.set_visible(self.root_switch.get_active())
        self._schedule_preview()

    # ----------------------------------------------------- live re-assess --

    def _command_text(self, item: ItemState) -> str:
        buf = item.cmd_buffer
        return buf.get_text(buf.get_start_iter(), buf.get_end_iter(), False)

    def _schedule_preview(self) -> None:
        if self._preview_source is not None:
            GLib.source_remove(self._preview_source)
        self._preview_source = GLib.timeout_add(250, self._run_preview)

    def _run_preview(self) -> bool:
        self._preview_source = None
        self._update_edit_note()
        return False

    def _update_edit_note(self) -> None:
        item = self.items.get(self.current) if self.current else None
        if item is None or item.status != "pending":
            self.edit_note.set_visible(False)
            return
        text = self._command_text(item)
        edited = text.strip() != "\n".join(item.request.commands).strip()
        root_changed = self.root_switch.get_active() != item.request.requires_root
        if not edited and not root_changed:
            self.edit_note.set_visible(False)
            return
        risk = self.app.daemon.preview(item.request.request_id, [text], self.root_switch.get_active())
        parts = []
        if edited:
            parts.append("Edited by you.")
        parts.append(f"Re-assessed: {risk.level.name}")
        if risk.reasons:
            parts.append("(" + "; ".join(risk.reasons[:4]) + ")")
        if risk.blocked:
            parts.append("— these commands are BLOCKED and cannot be run.")
        elif risk.needs_root and not self.root_switch.get_active():
            parts.append("— these commands look like they need root; consider enabling 'Run as root'.")
        self.edit_note.set_label(" ".join(parts))
        for c in ("error", "warning"):
            self.edit_note.remove_css_class(c)
        if risk.blocked:
            self.edit_note.add_css_class("error")
        elif risk.level.name == "HIGH":
            self.edit_note.add_css_class("warning")
        self.edit_note.set_visible(True)

    # ------------------------------------------------------------ actions --

    def _on_approve_clicked(self, _btn: Any) -> None:
        rid = self.current
        item = self.items.get(rid) if rid else None
        if item is None or item.status != "pending":
            return
        text = self._command_text(item)
        as_root = self.root_switch.get_active()
        try:
            self.app.daemon.approve(
                rid,
                commands=[text],
                run_as_root=as_root,
                on_output=lambda stream, chunk: self._queue_output(rid, stream, chunk),
                on_done=lambda result: GLib.idle_add(self._on_done, rid, result),
            )
        except CommandBlocked as exc:
            self._alert("Blocked by safety policy",
                        "TuxPilot refuses to run these commands:\n• " + "\n• ".join(exc.risk.reasons))
            return
        except ValueError as exc:
            self._alert("Invalid commands", str(exc))
            return
        except (KeyError, RuntimeError) as exc:
            self.toasts.add_toast(Adw.Toast(title=str(exc)))
            return
        item.status = "running"
        item.out_buffer.insert_with_tags_by_name(
            item.out_buffer.get_end_iter(), ("$ (as root via pkexec)\n" if as_root else "$ (as you)\n"), "meta")
        self.output_exp.set_expanded(True)
        self._update_status(item)
        self._update_buttons()
        self._refresh_view()
        self.app.withdraw_notification(rid)

    def _queue_output(self, rid: str, stream: str, chunk: str) -> None:
        """Called from runner threads: batch output and flush on the main loop."""
        item = self.items.get(rid)
        if item is None:
            return
        with item.lock:
            item.pending_output.append((stream, chunk))
            if item.flush_scheduled:
                return
            item.flush_scheduled = True
        GLib.idle_add(self._flush_output, rid)

    def _flush_output(self, rid: str) -> bool:
        item = self.items.get(rid)
        if item is None:
            return False
        with item.lock:
            chunks, item.pending_output = item.pending_output, []
            item.flush_scheduled = False
        buf = item.out_buffer
        for stream, chunk in chunks:
            if stream == "stderr":
                buf.insert_with_tags_by_name(buf.get_end_iter(), chunk, "stderr")
            else:
                buf.insert(buf.get_end_iter(), chunk)
        # Keep the drawer bounded in memory.
        if buf.get_char_count() > 2_000_000:
            start = buf.get_start_iter()
            cut = buf.get_iter_at_offset(buf.get_char_count() - 1_500_000)
            buf.delete(start, cut)
        if rid == self.current:
            mark = buf.get_insert()
            buf.place_cursor(buf.get_end_iter())
            self.out_view.scroll_mark_onscreen(mark)
        return False

    def _on_done(self, rid: str, result: RemediationResult) -> bool:
        self._flush_output(rid)
        item = self.items.get(rid)
        if item is None:
            return False
        item.status = "done"
        item.result = result
        if rid == self.current:
            self._update_status(item)
            self._update_buttons()
        self._refresh_view()
        self.reload_history()
        ok = result.status == "approved" and result.exit_code == 0
        self.toasts.add_toast(Adw.Toast(title="Command finished successfully" if ok else "Command failed", timeout=4))
        return False

    def _on_dismiss_clicked(self, _btn: Any) -> None:
        if self.current:
            self._drop(self.current)

    def _on_reject_clicked(self, _btn: Any) -> None:
        rid = self.current
        if not rid or rid not in self.items or self.items[rid].status != "pending":
            return
        entry = Gtk.Entry(placeholder_text="Optional: tell the assistant why (sent back as feedback)")
        entry.set_activates_default(True)

        def on_response(_dialog: Any, response: str) -> None:
            if response == "reject":
                feedback = entry.get_text().strip() or None
                if not self.app.daemon.reject(rid, feedback):
                    self.toasts.add_toast(Adw.Toast(title="Request is no longer pending"))

        self._dialog("Reject this proposal?", "Nothing will be executed.", entry,
                     [("cancel", "Cancel", None), ("reject", "Reject", "destructive")],
                     default="reject", on_response=on_response)

    def _on_close_request(self, _win: Any) -> bool:
        """Closing the window (titlebar X) rejects the request being shown."""
        rid = self.current
        if rid and rid in self.items and self.items[rid].status == "pending":
            self.app.daemon.reject(rid, None, message="The user closed the approval dialog; nothing was executed")
            remaining = self.pending_count() - 1
            if remaining > 0:
                self.toasts.add_toast(Adw.Toast(
                    title=f"Rejected. {remaining} more request(s) still pending", timeout=5))
                return True  # keep the window so the rest of the queue stays visible
        self.set_visible(False)
        return True  # hide instead of destroy; the daemon keeps running

    def _on_page_changed(self, *_: Any) -> None:
        if self.stack.get_visible_child_name() == "history":
            self.reload_history()

    # ------------------------------------------------------------ history --

    def reload_history(self) -> None:
        while (row := self.history_list.get_first_child()) is not None:
            self.history_list.remove(row)
        entries = self.app.daemon.audit.recent(2000)
        grouped: dict[str, dict[str, Any]] = {}
        for e in entries:
            rid = e.get("request_id")
            if not rid:
                continue
            g = grouped.setdefault(rid, {"events": []})
            g["events"].append(e)
        if not grouped:
            row = Adw.ActionRow(title="No history yet")
            row.set_subtitle("Approved, rejected and expired proposals are logged to audit.jsonl")
            self.history_list.append(row)
            return
        for rid, g in list(reversed(list(grouped.items())))[:150]:
            events = g["events"]
            first, last = events[0], events[-1]
            diagnosis = (first.get("diagnosis") or "").strip().splitlines()[:1]
            title = diagnosis[0] if diagnosis else rid[:8]
            status = last.get("event", "?")
            if status == "executed":
                status = f"executed · exit {last.get('exit_code')}"
            risk = (first.get("risk") or {}).get("level", "")
            row = Adw.ExpanderRow()
            row.set_title(GLib.markup_escape_text(title[:120]))
            row.set_subtitle(GLib.markup_escape_text(f"{last.get('ts', '')} · {status} · {risk}"))
            cmds = next((e.get("commands") for e in reversed(events) if e.get("commands")), []) or []
            detail = "$ " + "\n$ ".join(cmds) if cmds else "(no commands recorded)"
            if last.get("feedback"):
                detail += f"\n\nFeedback: {last['feedback']}"
            if last.get("stdout"):
                detail += f"\n\nstdout:\n{last['stdout']}"
            if last.get("stderr"):
                detail += f"\n\nstderr:\n{last['stderr']}"
            lbl = _label(detail, wrap=True, selectable=True, css=("tp-terminal",))
            lbl.set_margin_start(12)
            lbl.set_margin_end(12)
            lbl.set_margin_top(6)
            lbl.set_margin_bottom(6)
            row.add_row(lbl)
            self.history_list.append(row)

    # ------------------------------------------------------------ dialogs --

    def _dialog(self, heading: str, body: str, extra: Any, responses: list[tuple[str, str, str | None]],
                default: str | None = None, on_response: Any = None) -> None:
        if hasattr(Adw, "AlertDialog"):  # libadwaita >= 1.5
            dialog = Adw.AlertDialog(heading=heading, body=body)
        else:  # libadwaita 1.2 - 1.4
            dialog = Adw.MessageDialog(transient_for=self, heading=heading, body=body)
        for rid, label, appearance in responses:
            dialog.add_response(rid, label)
            if appearance == "destructive":
                dialog.set_response_appearance(rid, Adw.ResponseAppearance.DESTRUCTIVE)
        if default:
            dialog.set_default_response(default)
        dialog.set_close_response("cancel" if any(r[0] == "cancel" for r in responses) else responses[0][0])
        if extra is not None:
            dialog.set_extra_child(extra)
        if on_response:
            dialog.connect("response", on_response)
        if hasattr(Adw, "AlertDialog") and isinstance(dialog, Adw.AlertDialog):
            dialog.present(self)
        else:
            dialog.present()
        if isinstance(extra, Gtk.Entry):
            # Typing must land in the text field, not on the focused default
            # button (where a space would activate the response).
            if hasattr(dialog, "set_focus"):
                dialog.set_focus(extra)
            GLib.idle_add(lambda: (extra.grab_focus(), False)[1])

    def _alert(self, heading: str, body: str) -> None:
        self._dialog(heading, body, None, [("ok", "OK", None)], default="ok")


class TuxPilotApp(Adw.Application if Adw else object):  # type: ignore[misc]
    def __init__(self, cfg: Config, background: bool = False) -> None:
        flags = getattr(Gio.ApplicationFlags, "DEFAULT_FLAGS", None) or Gio.ApplicationFlags.FLAGS_NONE
        super().__init__(application_id=APP_ID, flags=flags)
        self.cfg = cfg
        self.background = background
        self.daemon = ApprovalDaemon(cfg)
        self.window: ApprovalWindow | None = None
        self._first_activate = True
        self.exit_code = 0

    def do_startup(self) -> None:
        Adw.Application.do_startup(self)
        self.hold()  # keep running with no window: this is a background daemon
        provider = Gtk.CssProvider()
        provider.load_from_data(CSS) if not hasattr(provider, "load_from_string") else \
            provider.load_from_string(CSS.decode())
        from gi.repository import Gdk

        Gtk.StyleContext.add_provider_for_display(
            Gdk.Display.get_default(), provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)

        for name, cb, ptype in (("show", self._on_show, None),
                                ("show-request", self._on_show_request, GLib.VariantType.new("s")),
                                ("quit", lambda *_: self.quit(), None)):
            action = Gio.SimpleAction.new(name, ptype)
            action.connect("activate", cb)
            self.add_action(action)
        self.set_accels_for_action("app.quit", ["<Control>q"])

        self.window = ApprovalWindow(self)
        self.daemon.tracker.add_listener(self._on_tracker_event)
        try:
            self.daemon.start()
        except DaemonAlreadyRunning as exc:
            log.error("%s", exc)
            self.exit_code = 1
            self.release()
            self.quit()
            return
        except Exception as exc:
            log.error("could not start approval daemon: %s", exc)
            self.exit_code = 1
            self.release()
            self.quit()
            return
        log.info("tuxpilot-ui ready (socket %s)", self.daemon.socket_path)

    def do_activate(self) -> None:
        if self._first_activate and self.background:
            self._first_activate = False
            return
        self._first_activate = False
        if self.window is not None:
            self.window.present()

    def do_shutdown(self) -> None:
        try:
            self.daemon.stop()
        finally:
            Adw.Application.do_shutdown(self)

    # Called from the IPC thread or runner threads: marshal to the main loop.
    def _on_tracker_event(self, event: str, request_id: str, obj: Any) -> None:
        if event == "added":
            GLib.idle_add(self._request_added, obj)
        elif event == "removed":
            GLib.idle_add(self._request_removed, request_id, obj)

    def _request_added(self, request: RemediationRequest) -> bool:
        assert self.window is not None
        self.window.add_request(request)
        self.window.present()
        try:
            self._notify(request)
        except Exception:  # a broken notification must never hide a pending request
            log.warning("could not send desktop notification", exc_info=True)
        return False

    def _request_removed(self, request_id: str, result: RemediationResult) -> bool:
        if self.window is not None:
            self.window.request_removed(request_id, result)
        self.withdraw_notification(request_id)
        return False

    def _notify(self, request: RemediationRequest) -> None:
        level = (request.assessed_risk or {}).get("level", request.risk_level)
        notif = Gio.Notification.new(f"TuxPilot: {level.lower()}-risk fix proposed")
        body = request.diagnosis.strip().splitlines()[0][:160] if request.diagnosis.strip() else ""
        if request.requires_root:
            body += "\n(Requires root)"
        notif.set_body(body + "\nReview it before anything runs.")
        prio = Gio.NotificationPriority.HIGH if level == "HIGH" else Gio.NotificationPriority.NORMAL
        notif.set_priority(prio)
        # PyGObject exposes g_notification_*_target_value() under these names.
        target = GLib.Variant.new_string(request.request_id)
        notif.set_default_action_and_target("app.show-request", target)
        notif.add_button_with_target("Review", "app.show-request", target)
        self.send_notification(request.request_id, notif)

    def _on_show(self, *_: Any) -> None:
        if self.window is not None:
            self.window.present()

    def _on_show_request(self, _action: Any, param: Any) -> None:
        if self.window is None:
            return
        rid = param.get_string()
        if rid in self.window.items:
            self.window.stack.set_visible_child_name("requests")
            self.window._show(rid)
        self.window.present()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="tuxpilot-ui", description="TuxPilot approval daemon and UI")
    parser.add_argument("--background", action="store_true",
                        help="start hidden; the window appears when a request arrives (used by the systemd unit)")
    parser.add_argument("--socket", help="override the Unix socket path")
    parser.add_argument("--log-level", default="INFO")
    args = parser.parse_args(argv)

    logging.basicConfig(stream=sys.stderr, level=args.log_level.upper(),
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    if _GTK_ERROR is not None:
        print(
            "tuxpilot-ui needs GTK4 + Libadwaita Python bindings from your distro:\n"
            "  Debian/Ubuntu/Mint: sudo apt install python3-gi gir1.2-gtk-4.0 gir1.2-adw-1\n"
            "  Fedora:             sudo dnf install python3-gobject gtk4 libadwaita\n"
            "  Arch:               sudo pacman -S python-gobject gtk4 libadwaita\n"
            "  openSUSE:           sudo zypper install python3-gobject-Gdk typelib-1_0-Adw-1\n"
            "and a venv created with --system-site-packages.\n"
            f"(import error: {_GTK_ERROR})",
            file=sys.stderr,
        )
        return 1
    cfg = load_config()
    if args.socket:
        cfg.socket_path = args.socket
    app = TuxPilotApp(cfg, background=args.background)
    for sig in (signal.SIGINT, signal.SIGTERM):
        GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, sig, lambda *_: (app.quit(), False)[1])
    status = app.run([sys.argv[0]])
    return app.exit_code or status


if __name__ == "__main__":
    raise SystemExit(main())

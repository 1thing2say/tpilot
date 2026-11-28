"""Safe config-file reader with symlink resolution, allowlist and secret redaction."""

from __future__ import annotations

import os
import stat
from typing import Any

from tuxpilot.registry import tuxpilot_tool
from tuxpilot.safety import redact_secrets, resolve_read_path, truncate_text
from tuxpilot.tools import current_config

MAX_READ_BYTES = 4 * 1024 * 1024


@tuxpilot_tool(category="files")
def read_config_file(path: str) -> dict[str, Any]:
    """Read a text configuration or log file, e.g. "/etc/fstab",
    "/etc/default/grub", "/var/log/Xorg.0.log" or "~/.config/monitors.xml".

    Only absolute paths (or ~/...) inside the allowlist are readable (default:
    /etc/, /var/log/, ~/.config/). Symlinks are resolved before checking.
    Secrets (shadow files, SSH/GPG keys, .env, keyrings, browser/credential
    stores, ...) are always refused, and obvious `password = ...` style values
    are redacted. Output is truncated to the configured budget.
    """
    cfg = current_config()
    resolved = resolve_read_path(path, cfg)

    fd = os.open(resolved, os.O_RDONLY | os.O_NOFOLLOW | os.O_NOCTTY | os.O_NONBLOCK)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):  # swapped after the check (TOCTOU)?
            raise PermissionError(f"{resolved} is not a regular file")
        size = st.st_size
        data = os.read(fd, MAX_READ_BYTES)
    finally:
        os.close(fd)

    if b"\x00" in data[:8192]:
        return {"path_requested": path, "path_resolved": str(resolved), "size_bytes": size,
                "error": "binary file; refusing to return its contents"}

    text = data.decode("utf-8", errors="replace")
    redactions = 0
    if cfg.redact_secrets:
        text, redactions = redact_secrets(text)
    t = truncate_text(text, cfg.max_output_bytes, cfg.max_output_lines, "head")
    result: dict[str, Any] = {
        "path_requested": path,
        "path_resolved": str(resolved),
        "size_bytes": size,
        "content": t.text,
        "truncated": t.truncated or size > MAX_READ_BYTES,
        "total_lines": t.total_lines,
        "shown_lines": t.shown_lines,
    }
    if redactions:
        result["redacted_values"] = redactions
    return result

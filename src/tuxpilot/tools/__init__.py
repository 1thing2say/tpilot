"""Built-in read-only diagnostic tools (auto-discovered by the registry).

Every module in this package is imported by ``ToolRegistry.load_builtin_tools``
and registers its tools with ``@tuxpilot_tool``. Modules starting with ``_`` are
skipped. Tools must:

* be read-only (changes go through ``propose_remediation``),
* call external programs only via ``tuxpilot.safety.run_command`` (shell=False,
  stdin=/dev/null, bounded output),
* return JSON-serialisable dicts with ``truncated`` metadata where relevant.
"""

from __future__ import annotations

import threading

from tuxpilot.config import Config, load_config

_lock = threading.Lock()
_config: Config | None = None


def current_config() -> Config:
    """The active Config (loaded lazily from config.toml on first use)."""
    global _config
    with _lock:
        if _config is None:
            _config = load_config()
        return _config


def set_config(cfg: Config | None) -> None:
    global _config
    with _lock:
        _config = cfg

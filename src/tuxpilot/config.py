"""TOML configuration loader with safe defaults.

User policy lives in ``$XDG_CONFIG_HOME/tuxpilot/config.toml`` (normally
``~/.config/tuxpilot/config.toml``). Every key is optional; unknown keys are
logged and ignored, and values of the wrong type are rejected with a clear error
so a typo can never silently weaken the safety policy.
"""

from __future__ import annotations

import logging
import os
import tomllib
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

DEFAULT_ALLOWED_READ_PATHS: tuple[str, ...] = ("/etc/", "/var/log/", "~/.config/")


class ConfigError(ValueError):
    """Raised when config.toml exists but is invalid."""


def _xdg_dir(env: str, fallback: str) -> Path:
    value = os.environ.get(env)
    if value and os.path.isabs(value):
        return Path(value)
    return Path.home() / fallback


def config_dir() -> Path:
    return _xdg_dir("XDG_CONFIG_HOME", ".config") / "tuxpilot"


def data_dir() -> Path:
    return _xdg_dir("XDG_DATA_HOME", ".local/share") / "tuxpilot"


def default_config_path() -> Path:
    override = os.environ.get("TUXPILOT_CONFIG")
    if override:
        return Path(override).expanduser()
    return config_dir() / "config.toml"


@dataclass(slots=True)
class Config:
    # LLM context guardrails
    max_output_bytes: int = 32 * 1024
    max_output_lines: int = 200
    command_timeout_sec: float = 20.0

    # Approval flow
    approval_timeout_sec: float = 300.0
    execution_timeout_sec: float = 900.0

    # Safety policy (additive: user patterns can only add restrictions)
    extra_blocked_patterns: list[str] = field(default_factory=list)
    allowed_read_paths: list[str] = field(default_factory=lambda: list(DEFAULT_ALLOWED_READ_PATHS))
    extra_blocked_read_paths: list[str] = field(default_factory=list)
    redact_secrets: bool = True

    # Audit log
    audit_retention_days: int = 30
    audit_max_bytes: int = 5 * 1024 * 1024

    # IPC (empty = auto: $XDG_RUNTIME_DIR/tuxpilot.sock or /tmp/tuxpilot-$UID/tuxpilot.sock)
    socket_path: str = ""

    def validate(self) -> None:
        if self.max_output_bytes < 1024:
            raise ConfigError("max_output_bytes must be >= 1024")
        if self.max_output_lines < 10:
            raise ConfigError("max_output_lines must be >= 10")
        for name in ("approval_timeout_sec", "execution_timeout_sec", "command_timeout_sec"):
            if getattr(self, name) <= 0:
                raise ConfigError(f"{name} must be > 0")
        if self.audit_retention_days < 1:
            raise ConfigError("audit_retention_days must be >= 1")
        if self.audit_max_bytes < 4096:
            raise ConfigError("audit_max_bytes must be >= 4096")
        if not self.allowed_read_paths:
            log.warning("allowed_read_paths is empty: read_config_file will refuse every path")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


_TYPES: dict[str, tuple[type, ...]] = {
    "max_output_bytes": (int,),
    "max_output_lines": (int,),
    "command_timeout_sec": (int, float),
    "approval_timeout_sec": (int, float),
    "execution_timeout_sec": (int, float),
    "extra_blocked_patterns": (list,),
    "allowed_read_paths": (list,),
    "extra_blocked_read_paths": (list,),
    "redact_secrets": (bool,),
    "audit_retention_days": (int,),
    "audit_max_bytes": (int,),
    "socket_path": (str,),
}


def config_from_mapping(raw: dict[str, Any]) -> Config:
    """Build a validated Config from a parsed TOML mapping.

    Accepts keys at top level or under a ``[tuxpilot]`` table.
    """
    if "tuxpilot" in raw and isinstance(raw["tuxpilot"], dict):
        merged = dict(raw)
        merged.pop("tuxpilot")
        merged.update(raw["tuxpilot"])
        raw = merged

    known = {f.name for f in fields(Config)}
    kwargs: dict[str, Any] = {}
    for key, value in raw.items():
        if key not in known:
            log.warning("config: ignoring unknown key %r", key)
            continue
        expected = _TYPES[key]
        # bool is a subclass of int: refuse `max_output_bytes = true`.
        if isinstance(value, bool) and bool not in expected:
            raise ConfigError(f"config key {key!r} must be {expected[0].__name__}, got bool")
        if not isinstance(value, expected):
            raise ConfigError(
                f"config key {key!r} must be {expected[0].__name__}, got {type(value).__name__}"
            )
        if isinstance(value, list):
            if not all(isinstance(item, str) for item in value):
                raise ConfigError(f"config key {key!r} must be a list of strings")
            value = list(value)
        kwargs[key] = value

    cfg = Config(**kwargs)
    cfg.validate()
    # Compile user regexes now so a bad pattern fails loudly at load time.
    from tuxpilot.safety import compile_patterns

    compile_patterns(cfg.extra_blocked_patterns)
    return cfg


def load_config(path: str | os.PathLike[str] | None = None) -> Config:
    """Load config.toml, falling back to defaults when it does not exist."""
    cfg_path = Path(path) if path is not None else default_config_path()
    if not cfg_path.is_file():
        return Config()
    try:
        with cfg_path.open("rb") as fh:
            raw = tomllib.load(fh)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{cfg_path}: invalid TOML: {exc}") from exc
    return config_from_mapping(raw)

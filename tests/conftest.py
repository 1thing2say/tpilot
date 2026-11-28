"""Shared fixtures: every test runs with private XDG dirs and default config."""

from __future__ import annotations

from pathlib import Path

import pytest

from tuxpilot.config import Config
from tuxpilot.tools import set_config


@pytest.fixture(autouse=True)
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    runtime = tmp_path / "run"
    for d in (home, runtime):
        d.mkdir()
    runtime.chmod(0o700)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    monkeypatch.setenv("XDG_DATA_HOME", str(home / ".local" / "share"))
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime))
    monkeypatch.delenv("TUXPILOT_SOCKET", raising=False)
    monkeypatch.delenv("TUXPILOT_CONFIG", raising=False)
    set_config(Config())
    yield tmp_path
    set_config(None)
    # Surface leaked sockets/transports in the test that leaked them.
    import gc

    gc.collect()


@pytest.fixture
def short_tmp() -> Path:
    """A short directory for Unix sockets (sun_path is limited to ~107 bytes)."""
    import tempfile

    d = Path(tempfile.mkdtemp(prefix="tp-"))
    d.chmod(0o700)
    yield d
    for p in sorted(d.rglob("*"), reverse=True):
        try:
            p.unlink() if not p.is_dir() else p.rmdir()
        except OSError:
            pass
    try:
        d.rmdir()
    except OSError:
        pass

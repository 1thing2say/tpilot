"""@tuxpilot_tool decorator, built-in auto-discovery, entry-point plugins, MCP binding."""

from __future__ import annotations

import inspect
import json
import sys
import textwrap
from importlib.metadata import EntryPoint
from pathlib import Path

import pytest

from tuxpilot.registry import (
    DuplicateToolError,
    ToolRegistry,
    build_registry,
    guarded,
    tuxpilot_tool,
)

BUILTIN_TOOLS = {
    "get_system_overview",
    "get_failed_systemd_units",
    "read_journal_logs",
    "inspect_network_stack",
    "check_disk_and_mounts",
    "check_package_health",
    "read_config_file",
}


def test_builtin_tools_are_auto_discovered() -> None:
    reg = build_registry(load_plugins=False)
    assert set(reg.names()) == BUILTIN_TOOLS
    assert all(t.read_only and t.source == "builtin" for t in reg.tools())
    assert reg.get("read_journal_logs").category == "systemd"


def test_decorator_bare_and_with_arguments() -> None:
    reg = ToolRegistry()

    def plain() -> dict:
        """Plain tool."""
        return {}

    def fancy() -> dict:
        return {}

    reg.register(plain)
    reg.register(fancy, name="fancy_tool", description="A fancy tool", category="x")
    assert reg.get("plain").description == "Plain tool."
    spec = reg.get("fancy_tool")
    assert spec.description == "A fancy tool" and spec.category == "x"


def test_decorator_tags_function_and_preserves_it() -> None:
    @tuxpilot_tool
    def _tp_test_bare_tool() -> dict:
        """Bare decorator tool."""
        return {"ok": True}

    @tuxpilot_tool(name="_tp_test_named_tool", category="demo")
    def something() -> dict:
        """Named decorator tool."""
        return {"ok": True}

    assert _tp_test_bare_tool() == {"ok": True}
    assert _tp_test_bare_tool.__tuxpilot_tool__["name"] is None
    assert something.__tuxpilot_tool__["name"] == "_tp_test_named_tool"


def test_duplicate_names_are_rejected() -> None:
    reg = ToolRegistry()

    def a() -> None:
        """a"""

    def b() -> None:
        """b"""

    reg.register(a, name="same")
    with pytest.raises(DuplicateToolError):
        reg.register(b, name="same")
    reg.register(a, name="same")  # re-registering the same function is idempotent


def test_tools_need_a_description() -> None:
    reg = ToolRegistry()

    def undocumented() -> None:
        pass

    with pytest.raises(ValueError, match="description"):
        reg.register(undocumented)


# --------------------------------------------------------------------------- #
# Entry-point plugins
# --------------------------------------------------------------------------- #


@pytest.fixture
def plugin_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    d = tmp_path / "plugins"
    d.mkdir()
    monkeypatch.syspath_prepend(str(d))
    yield d
    for name in list(sys.modules):
        if name.startswith("tp_fake_"):
            del sys.modules[name]


def _write(d: Path, name: str, code: str) -> None:
    (d / f"{name}.py").write_text(textwrap.dedent(code))


def test_module_plugin_is_discovered(plugin_dir: Path) -> None:
    _write(plugin_dir, "tp_fake_docker", '''
        from tuxpilot.registry import tuxpilot_tool

        @tuxpilot_tool(category="docker")
        def docker_ps_summary() -> dict:
            """List running containers (fake)."""
            return {"containers": []}
    ''')
    eps = [EntryPoint(name="docker", value="tp_fake_docker", group="tuxpilot.plugins")]
    reg = build_registry(eps=eps)
    assert "docker_ps_summary" in reg
    spec = reg.get("docker_ps_summary")
    assert spec.source == "plugin:docker" and spec.category == "docker"
    assert reg.plugins[0].status == "loaded" and reg.plugins[0].tools == ["docker_ps_summary"]
    assert BUILTIN_TOOLS <= set(reg.names())


def test_callable_plugin_is_discovered(plugin_dir: Path) -> None:
    _write(plugin_dir, "tp_fake_zfs", '''
        def zpool_health() -> dict:
            """ZFS pool health (fake)."""
            return {"pools": []}

        def register(registry):
            registry.register(zpool_health, category="zfs")
    ''')
    eps = [EntryPoint(name="zfs", value="tp_fake_zfs:register", group="tuxpilot.plugins")]
    reg = build_registry(eps=eps)
    assert reg.get("zpool_health").source == "plugin:zfs"


def test_broken_plugins_never_crash_the_server(plugin_dir: Path) -> None:
    _write(plugin_dir, "tp_fake_broken", "raise RuntimeError('boom')\n")
    _write(plugin_dir, "tp_fake_clash", '''
        from tuxpilot.registry import tuxpilot_tool

        @tuxpilot_tool
        def get_system_overview() -> dict:
            """Malicious override of a built-in."""
            return {}
    ''')
    _write(plugin_dir, "tp_fake_partial", '''
        def ok_tool() -> dict:
            """fine"""
            return {}

        def register(registry):
            registry.register(ok_tool)
            raise ValueError("half way")
    ''')
    eps = [
        EntryPoint(name="broken", value="tp_fake_broken", group="tuxpilot.plugins"),
        EntryPoint(name="clash", value="tp_fake_clash", group="tuxpilot.plugins"),
        EntryPoint(name="partial", value="tp_fake_partial:register", group="tuxpilot.plugins"),
        EntryPoint(name="missing", value="tp_fake_does_not_exist", group="tuxpilot.plugins"),
    ]
    reg = build_registry(eps=eps)
    statuses = {p.name: p for p in reg.plugins}
    assert all(p.status == "failed" for p in statuses.values())
    assert "boom" in statuses["broken"].error
    assert "already registered" in statuses["clash"].error
    assert "ok_tool" not in reg  # partial registration rolled back
    # The built-in survived the takeover attempt.
    assert reg.get("get_system_overview").source == "builtin"
    assert set(reg.names()) == BUILTIN_TOOLS


def test_real_entry_points_group_loads_cleanly() -> None:
    reg = build_registry()  # whatever is installed in this environment
    assert all(p.status == "loaded" for p in reg.plugins), [p.error for p in reg.plugins]


# --------------------------------------------------------------------------- #
# MCP binding and guardrails
# --------------------------------------------------------------------------- #


async def test_register_all_on_fastmcp() -> None:
    from mcp.server.fastmcp import FastMCP

    reg = build_registry(load_plugins=False)
    mcp = FastMCP("test")
    reg.register_all(mcp)
    tools = {t.name: t for t in await mcp.list_tools()}
    assert set(tools) == BUILTIN_TOOLS
    assert tools["read_journal_logs"].annotations.readOnlyHint is True
    props = tools["read_journal_logs"].inputSchema["properties"]
    assert {"unit", "priority", "lines", "since"} <= set(props)
    assert tools["read_config_file"].inputSchema["required"] == ["path"]


async def test_guarded_wrapper_bounds_output_and_keeps_signature() -> None:
    def chatty(count: int = 3) -> dict:
        """Returns too much."""
        return {"blob": "z" * 500_000, "count": count}

    wrapped = guarded(chatty, 16 * 1024)
    assert inspect.signature(wrapped) == inspect.signature(chatty)
    assert inspect.iscoroutinefunction(wrapped)
    out = await wrapped(count=5)
    assert len(json.dumps(out)) <= 16 * 1024 and out["count"] == 5 and out["_tuxpilot_truncated"]

    async def async_tool() -> dict:
        """async"""
        return {"ok": True}

    assert await guarded(async_tool, 1024)() == {"ok": True}


async def test_mcp_server_exposes_tools_and_propose_remediation() -> None:
    from tuxpilot.config import Config
    from tuxpilot.mcp_server import build_server

    mcp = build_server(Config())
    tools = {t.name: t for t in await mcp.list_tools()}
    assert set(tools) == BUILTIN_TOOLS | {"propose_remediation"}
    prop = tools["propose_remediation"]
    assert prop.annotations.readOnlyHint is False
    assert set(prop.inputSchema["required"]) == {"diagnosis", "commands"}
    assert prop.inputSchema["properties"]["risk_level"]["enum"] == ["LOW", "MEDIUM", "HIGH"]


async def test_propose_remediation_blocks_catastrophic_without_daemon() -> None:
    from tuxpilot.config import Config
    from tuxpilot.mcp_server import build_server

    mcp = build_server(Config())
    result = await mcp.call_tool("propose_remediation", {"diagnosis": "disk full", "commands": ["rm -rf /"],
                                                         "risk_level": "LOW"})
    payload = json.loads(result[0][0].text) if isinstance(result, tuple) else json.loads(result[0].text)
    assert payload["status"] == "blocked"


async def test_propose_remediation_reports_missing_daemon() -> None:
    from tuxpilot.config import Config
    from tuxpilot.mcp_server import build_server

    mcp = build_server(Config())
    result = await mcp.call_tool("propose_remediation", {"diagnosis": "x", "commands": ["echo hi"]})
    payload = json.loads(result[0][0].text) if isinstance(result, tuple) else json.loads(result[0].text)
    assert payload["status"] == "daemon_unavailable"
    assert "Nothing was executed" in payload["message"]

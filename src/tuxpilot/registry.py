"""Tool registry: the ``@tuxpilot_tool`` decorator and the plugin loader.

Built-in tools live in ``tuxpilot.tools.*`` and register themselves at import
time. Third-party packages expose an entry point in the ``tuxpilot.plugins``
group pointing at either:

* a **module** whose import registers tools via ``@tuxpilot_tool`` (and/or
  distro providers via ``@register_provider``), or
* a **callable** ``register(registry: ToolRegistry) -> None``.

Example ``pyproject.toml`` of a plugin::

    [project.entry-points."tuxpilot.plugins"]
    docker = "tuxpilot_docker.tools"

Every registered tool is wrapped so that its result is bounded by
``max_output_bytes`` (LLM context guardrail) and synchronous tools run in a
worker thread (a slow diagnostic never stalls a pending ``propose_remediation``).
"""

from __future__ import annotations

import functools
import importlib
import inspect
import logging
import pkgutil
from dataclasses import dataclass, field
from importlib.metadata import EntryPoint, entry_points
from types import ModuleType
from typing import Any, Callable, Iterable, TypeVar, overload

log = logging.getLogger(__name__)

PLUGIN_GROUP = "tuxpilot.plugins"
F = TypeVar("F", bound=Callable[..., Any])


class DuplicateToolError(ValueError):
    pass


@dataclass(slots=True)
class ToolSpec:
    name: str
    func: Callable[..., Any]
    description: str
    category: str = "general"
    read_only: bool = True
    source: str = "builtin"


@dataclass(slots=True)
class PluginInfo:
    name: str
    value: str
    status: str = "loaded"  # loaded | failed
    error: str | None = None
    tools: list[str] = field(default_factory=list)
    distribution: str | None = None


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: dict[str, ToolSpec] = {}
        self.plugins: list[PluginInfo] = []
        self._current_source = "builtin"

    # ---- registration ---------------------------------------------------- #

    def register(
        self,
        func: Callable[..., Any],
        *,
        name: str | None = None,
        description: str | None = None,
        category: str | None = None,
        read_only: bool = True,
    ) -> ToolSpec:
        tool_name = name or func.__name__
        if not tool_name.isidentifier():
            raise ValueError(f"invalid tool name {tool_name!r}")
        existing = self._tools.get(tool_name)
        if existing is not None:
            if getattr(existing.func, "__qualname__", None) == getattr(func, "__qualname__", None) and \
                    getattr(existing.func, "__module__", None) == getattr(func, "__module__", None):
                return existing  # module re-imported: idempotent
            raise DuplicateToolError(
                f"tool {tool_name!r} already registered by {existing.source} "
                f"({existing.func.__module__}.{existing.func.__qualname__})"
            )
        doc = description or inspect.getdoc(func) or ""
        if not doc:
            raise ValueError(f"tool {tool_name!r} needs a description or docstring (the LLM reads it)")
        module = getattr(func, "__module__", "") or ""
        spec = ToolSpec(
            name=tool_name,
            func=func,
            description=doc,
            category=category or module.rsplit(".", 1)[-1] or "general",
            read_only=read_only,
            source=self._current_source,
        )
        self._tools[tool_name] = spec
        return spec

    def unregister(self, name: str) -> None:
        self._tools.pop(name, None)

    def get(self, name: str) -> ToolSpec | None:
        return self._tools.get(name)

    def tools(self) -> list[ToolSpec]:
        return list(self._tools.values())

    def names(self) -> list[str]:
        return list(self._tools)

    def __contains__(self, name: object) -> bool:
        return name in self._tools

    def __len__(self) -> int:
        return len(self._tools)

    # ---- discovery ------------------------------------------------------- #

    def load_builtin_tools(self) -> list[str]:
        """Import every module in ``tuxpilot.tools`` (auto-discovery)."""
        import tuxpilot.tools as pkg

        loaded = []
        for mod in pkgutil.iter_modules(pkg.__path__, prefix=f"{pkg.__name__}."):
            if mod.name.rsplit(".", 1)[-1].startswith("_"):
                continue
            module = importlib.import_module(mod.name)
            self._register_module_tools(module)
            loaded.append(mod.name)
        return loaded

    def _register_module_tools(self, module: ModuleType) -> list[str]:
        """Register functions in ``module`` tagged by ``@tuxpilot_tool``.

        The decorator registers into the default registry at import time; when a
        module was imported earlier (e.g. by another registry instance in tests),
        we pick the tagged functions up from the module itself.
        """
        names = []
        for obj in vars(module).values():
            meta = getattr(obj, "__tuxpilot_tool__", None)
            if meta is not None and getattr(obj, "__module__", None) == module.__name__:
                spec = self.register(obj, **meta)
                names.append(spec.name)
        return names

    def load_plugins(self, eps: Iterable[EntryPoint] | None = None) -> list[PluginInfo]:
        """Load third-party plugins. A broken plugin is logged, never fatal."""
        if eps is None:
            eps = entry_points(group=PLUGIN_GROUP)
        results = []
        for ep in eps:
            dist = getattr(getattr(ep, "dist", None), "name", None)
            info = PluginInfo(name=ep.name, value=ep.value, distribution=dist)
            before = set(self._tools)
            self._current_source = f"plugin:{ep.name}"
            try:
                obj = ep.load()
                if isinstance(obj, ModuleType):
                    self._register_module_tools(obj)
                elif callable(obj):
                    obj(self)
                else:
                    raise TypeError(f"entry point must be a module or callable, got {type(obj).__name__}")
            except Exception as exc:
                info.status = "failed"
                info.error = f"{type(exc).__name__}: {exc}"
                log.warning("plugin %s (%s) failed to load: %s", ep.name, ep.value, info.error)
                # Roll back partial registrations from the failed plugin.
                for name in set(self._tools) - before:
                    self._tools.pop(name, None)
            finally:
                self._current_source = "builtin"
            info.tools = sorted(set(self._tools) - before)
            results.append(info)
        self.plugins.extend(results)
        return results

    # ---- MCP binding ----------------------------------------------------- #

    def register_all(self, mcp: Any, max_output_bytes: int = 32 * 1024) -> list[str]:
        """Attach every tool to a FastMCP instance with output guardrails."""
        from mcp.types import ToolAnnotations

        names = []
        for spec in self._tools.values():
            wrapped = guarded(spec.func, max_output_bytes * 2)
            mcp.add_tool(
                wrapped,
                name=spec.name,
                description=spec.description,
                annotations=ToolAnnotations(
                    readOnlyHint=spec.read_only,
                    destructiveHint=not spec.read_only,
                    idempotentHint=spec.read_only,
                    openWorldHint=False,
                ),
            )
            names.append(spec.name)
        return names


def guarded(func: Callable[..., Any], max_bytes: int) -> Callable[..., Any]:
    """Wrap a tool: bound its JSON result and run sync functions off the event loop.

    ``functools.wraps`` keeps ``__wrapped__`` so FastMCP derives the same input
    schema from the original signature.
    """
    from tuxpilot.safety import bound_json_payload

    if inspect.iscoroutinefunction(func):
        @functools.wraps(func)
        async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
            return bound_json_payload(await func(*args, **kwargs), max_bytes)

        return async_wrapper

    @functools.wraps(func)
    async def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
        import anyio.to_thread

        result = await anyio.to_thread.run_sync(functools.partial(func, *args, **kwargs))
        return bound_json_payload(result, max_bytes)

    return sync_wrapper


# The process-wide default registry used by the decorator.
default_registry = ToolRegistry()


@overload
def tuxpilot_tool(func: F) -> F: ...
@overload
def tuxpilot_tool(
    *, name: str | None = None, description: str | None = None,
    category: str | None = None, read_only: bool = True,
) -> Callable[[F], F]: ...


def tuxpilot_tool(
    func: Callable[..., Any] | None = None,
    *,
    name: str | None = None,
    description: str | None = None,
    category: str | None = None,
    read_only: bool = True,
) -> Any:
    """Register a function as an MCP tool. Usable bare or with arguments.

    Tools should be read-only diagnostics. Anything that changes the system must
    go through ``propose_remediation`` and human approval instead.
    """

    def decorator(fn: F) -> F:
        meta = {"name": name, "description": description, "category": category, "read_only": read_only}
        fn.__tuxpilot_tool__ = meta  # type: ignore[attr-defined]
        try:
            default_registry.register(fn, **meta)
        except DuplicateToolError:
            # Real conflicts are reported when a registry loads the module
            # (build_registry / load_plugins), where they can be attributed.
            log.debug("duplicate tool name %r in default registry", meta["name"] or fn.__name__)
        return fn

    if func is not None:
        return decorator(func)  # type: ignore[arg-type]
    return decorator


def build_registry(load_plugins: bool = True, eps: Iterable[EntryPoint] | None = None) -> ToolRegistry:
    """Fresh registry with built-ins (and optionally plugins) loaded."""
    reg = ToolRegistry()
    reg.load_builtin_tools()
    if load_plugins:
        reg.load_plugins(eps)
    return reg

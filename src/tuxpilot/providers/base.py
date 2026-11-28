"""``DistroProvider`` interface and ``/etc/os-release`` auto-detection.

A provider encapsulates distro-specific, strictly **read-only** knowledge:
which package manager is in use, where its lock files live, and how to check
package-database health. Selection uses ``ID`` / ``ID_LIKE`` from os-release, so
derivatives (Linux Mint, Pop!_OS, EndeavourOS, Rocky, ...) map to their family.

Plugins can add providers::

    from tuxpilot.providers import DistroProvider, register_provider

    @register_provider
    class GentooProvider(DistroProvider):
        name = "gentoo"
        ids = ("gentoo",)
        package_manager = "portage"
        ...
"""

from __future__ import annotations

import abc
import logging
import os
import shutil
from pathlib import Path
from typing import Any, Callable, ClassVar, Mapping, Sequence

from tuxpilot.safety import run_command

log = logging.getLogger(__name__)

OS_RELEASE_PATHS = ("/etc/os-release", "/usr/lib/os-release")
Runner = Callable[..., dict[str, Any]]


def parse_os_release(text: str) -> dict[str, str]:
    """Parse os-release(5) syntax: KEY=value with optional shell-style quoting."""
    data: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        if not key.isidentifier():
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            quote = value[0]
            value = value[1:-1]
            if quote == '"':
                for esc in ('\\\\', '\\"', "\\$", "\\`"):
                    value = value.replace(esc, esc[1])
        data[key] = value
    return data


def read_os_release(paths: Sequence[str | os.PathLike[str]] = OS_RELEASE_PATHS) -> dict[str, str]:
    for path in paths:
        try:
            return parse_os_release(Path(path).read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
    return {}


def running_processes(names: Sequence[str]) -> list[dict[str, Any]]:
    """Find running processes by comm name (read-only scan of /proc)."""
    wanted = set(names)
    found = []
    for entry in Path("/proc").iterdir() if Path("/proc").is_dir() else []:
        if not entry.name.isdigit():
            continue
        try:
            comm = (entry / "comm").read_text().strip()
        except OSError:
            continue
        if comm in wanted:
            found.append({"pid": int(entry.name), "name": comm})
    return found


class DistroProvider(abc.ABC):
    """Base class for distro families. Subclasses must stay read-only."""

    name: ClassVar[str] = "base"
    ids: ClassVar[tuple[str, ...]] = ()
    package_manager: ClassVar[str] = "unknown"
    lock_files: ClassVar[tuple[str, ...]] = ()
    process_names: ClassVar[tuple[str, ...]] = ()
    priority: ClassVar[int] = 0  # tie-breaker: higher wins

    def __init__(self, os_release: Mapping[str, str] | None = None, runner: Runner | None = None) -> None:
        self.os_release = dict(os_release or {})
        self._runner = runner or run_command

    # ---- detection ------------------------------------------------------- #

    @classmethod
    def match_score(cls, os_release: Mapping[str, str]) -> int:
        """100 for an exact ID match, 50-ish for ID_LIKE, 0 for no match."""
        distro_id = os_release.get("ID", "").lower()
        likes = os_release.get("ID_LIKE", "").lower().split()
        if distro_id in cls.ids:
            return 100 + cls.priority
        for idx, like in enumerate(likes):
            if like in cls.ids:
                return 50 - idx + cls.priority
        return 0

    # ---- helpers --------------------------------------------------------- #

    def run(self, argv: Sequence[str], **kwargs: Any) -> dict[str, Any]:
        return self._runner(list(argv), **kwargs)

    @staticmethod
    def have(binary: str) -> bool:
        return shutil.which(binary) is not None

    def lock_status(self) -> dict[str, Any]:
        locks = [{"path": p, "exists": os.path.exists(p)} for p in self.lock_files]
        procs = running_processes(self.process_names)
        return {
            "lock_files": locks,
            "package_manager_processes": procs,
            "busy": bool(procs),
        }

    def describe(self) -> dict[str, Any]:
        return {
            "provider": self.name,
            "package_manager": self.package_manager,
            "distro": self.os_release.get("PRETTY_NAME") or self.os_release.get("NAME", "unknown"),
            "id": self.os_release.get("ID", "unknown"),
            "id_like": self.os_release.get("ID_LIKE", ""),
        }

    # ---- contract -------------------------------------------------------- #

    @abc.abstractmethod
    def package_checks(self) -> list[dict[str, Any]]:
        """Run read-only health checks; return a list of run_command results."""

    def problems(self, checks: list[dict[str, Any]]) -> list[str]:
        """Human-readable problem summary derived from checks (override as needed)."""
        return []

    def check_package_health(self) -> dict[str, Any]:
        checks = self.package_checks()
        locks = self.lock_status()
        problems = self.problems(checks)
        if locks["busy"]:
            names = ", ".join(sorted({p["name"] for p in locks["package_manager_processes"]}))
            problems.append(f"package manager currently running ({names}); a lock is likely held")
        return {
            **self.describe(),
            "healthy": not problems,
            "problems": problems,
            "locks": locks,
            "checks": checks,
        }


_PROVIDERS: list[type[DistroProvider]] = []


def register_provider(cls: type[DistroProvider]) -> type[DistroProvider]:
    if not (isinstance(cls, type) and issubclass(cls, DistroProvider)):
        raise TypeError("register_provider expects a DistroProvider subclass")
    if cls not in _PROVIDERS:
        _PROVIDERS.append(cls)
    return cls


def registered_providers() -> list[type[DistroProvider]]:
    from tuxpilot import providers as _pkg  # noqa: F401  (ensures built-ins are imported)

    return list(_PROVIDERS)


def detect_provider(os_release: Mapping[str, str] | None = None, runner: Runner | None = None) -> DistroProvider:
    """Pick the best provider for this machine (GenericLinuxProvider as fallback)."""
    info = dict(os_release) if os_release is not None else read_os_release()
    best: tuple[int, type[DistroProvider]] | None = None
    for cls in registered_providers():
        score = cls.match_score(info)
        if score > 0 and (best is None or score > best[0]):
            best = (score, cls)
    chosen = best[1] if best else GenericLinuxProvider
    log.debug("selected distro provider %s for ID=%s", chosen.name, info.get("ID"))
    return chosen(info, runner)


class GenericLinuxProvider(DistroProvider):
    """Fallback for unknown distros: probes whichever package manager exists."""

    name = "generic"
    ids = ()
    package_manager = "auto"

    _PROBES: ClassVar[tuple[tuple[str, list[str]], ...]] = (
        ("dpkg", ["dpkg", "--audit"]),
        ("pacman", ["pacman", "-Dk"]),
        ("dnf", ["dnf", "-C", "-q", "check"]),
        ("zypper", ["zypper", "--non-interactive", "--no-refresh", "verify", "--dry-run"]),
        ("apk", ["apk", "audit", "--system"]),
        ("xbps-pkgdb", ["xbps-pkgdb", "-a"]),
        ("emerge", ["emerge", "--check-news"]),
    )

    def package_checks(self) -> list[dict[str, Any]]:
        checks = [self.run(argv) for binary, argv in self._PROBES if self.have(binary)]
        if not checks:
            checks.append({"command": "", "available": False,
                           "error": "no supported package manager found on PATH"})
        return checks

    def describe(self) -> dict[str, Any]:
        info = super().describe()
        info["package_manager"] = ", ".join(b for b, _ in self._PROBES if self.have(b)) or "none found"
        return info

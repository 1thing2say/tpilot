"""Package-manager health via the active DistroProvider (strictly read-only)."""

from __future__ import annotations

from functools import partial
from typing import Any

from tuxpilot.providers import detect_provider
from tuxpilot.registry import tuxpilot_tool
from tuxpilot.safety import run_command
from tuxpilot.tools import current_config


@tuxpilot_tool(category="packages")
def check_package_health() -> dict[str, Any]:
    """Check the package manager for broken dependencies, half-configured or
    held packages, held/stale lock files and interrupted transactions. Uses the
    right backend for this distro (apt/dpkg, dnf/rpm, pacman, zypper). Never
    modifies anything: no refresh, no lock taken."""
    provider = detect_provider(runner=partial(run_command, cfg=current_config()))
    return provider.check_package_health()

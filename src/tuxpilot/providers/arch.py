"""Arch family: Arch Linux, EndeavourOS, Manjaro, Garuda, Artix, CachyOS, ..."""

from __future__ import annotations

import os
from typing import Any

from tuxpilot.providers.base import DistroProvider, register_provider


@register_provider
class ArchProvider(DistroProvider):
    name = "arch"
    ids = ("arch", "archarm", "endeavouros", "manjaro", "garuda", "artix", "cachyos", "arcolinux")
    package_manager = "pacman"
    lock_files = ("/var/lib/pacman/db.lck",)
    process_names = ("pacman", "yay", "paru", "pamac", "pamac-daemon", "packagekitd")

    def package_checks(self) -> list[dict[str, Any]]:
        return [
            # Checks that all dependencies in the local db are satisfied. Read-only.
            self.run(["pacman", "-Dk"]),
            # Orphans are informational, not errors (exit 1 when there are none).
            self.run(["pacman", "-Qdtq"], max_lines=50),
        ]

    def problems(self, checks: list[dict[str, Any]]) -> list[str]:
        problems = []
        if checks and checks[0].get("available") and checks[0].get("exit_code") not in (0, None):
            problems.append("pacman -Dk reports missing dependencies or conflicts")
        if os.path.exists("/var/lib/pacman/db.lck") and not self.lock_status()["busy"]:
            problems.append("stale /var/lib/pacman/db.lck exists but no pacman is running "
                            "(an interrupted transaction left the lock behind)")
        return problems

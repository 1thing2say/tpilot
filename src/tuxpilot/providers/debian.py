"""Debian family: Debian, Ubuntu, Linux Mint, Pop!_OS, elementary, Zorin, KDE neon, ..."""

from __future__ import annotations

import os
from typing import Any

from tuxpilot.providers.base import DistroProvider, register_provider


@register_provider
class DebianProvider(DistroProvider):
    name = "debian"
    ids = ("debian", "ubuntu", "linuxmint", "pop", "elementary", "zorin", "neon",
           "raspbian", "kali", "devuan", "mx", "deepin", "parrot", "tuxedo")
    package_manager = "apt/dpkg"
    lock_files = (
        "/var/lib/dpkg/lock-frontend",
        "/var/lib/dpkg/lock",
        "/var/lib/apt/lists/lock",
        "/var/cache/apt/archives/lock",
    )
    process_names = ("apt", "apt-get", "aptitude", "dpkg", "unattended-upgr", "packagekitd", "synaptic")

    UPDATES_DIR = "/var/lib/dpkg/updates"

    def package_checks(self) -> list[dict[str, Any]]:
        checks = [
            # Lists half-installed / half-configured packages. Read-only.
            self.run(["dpkg", "--audit"]),
            # -s (simulate) lets this run without root and without taking locks.
            self.run(["apt-get", "-s", "-q", "check"]),
            self.run(["apt-mark", "showhold"]),
        ]
        return checks

    def interrupted_transaction(self) -> bool:
        """dpkg leaves journal files in updates/ when interrupted mid-run."""
        try:
            return any(name.isdigit() for name in os.listdir(self.UPDATES_DIR))
        except OSError:
            return False

    def problems(self, checks: list[dict[str, Any]]) -> list[str]:
        problems = []
        audit, check, holds = (checks + [{}] * 3)[:3]
        if audit.get("available") and audit.get("stdout", "").strip():
            problems.append("dpkg --audit reports partially installed/configured packages")
        if check.get("available") and check.get("exit_code") not in (0, None):
            problems.append("apt-get check reports broken dependencies")
        if self.interrupted_transaction():
            problems.append("dpkg was interrupted (pending journal in /var/lib/dpkg/updates); "
                            "'dpkg --configure -a' is the usual fix")
        if holds.get("stdout", "").strip():
            problems.append("some packages are on hold: " + " ".join(holds["stdout"].split()[:20]))
        return problems

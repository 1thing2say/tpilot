"""Fedora / RHEL family: Fedora, RHEL, CentOS Stream, Rocky, Alma, Oracle, Nobara, ..."""

from __future__ import annotations

from typing import Any

from tuxpilot.providers.base import DistroProvider, register_provider


@register_provider
class FedoraProvider(DistroProvider):
    name = "fedora"
    ids = ("fedora", "rhel", "centos", "rocky", "almalinux", "ol", "nobara", "amzn",
           "ultramarine", "bazzite", "aurora", "bluefin")
    package_manager = "dnf/rpm"
    lock_files = ("/var/run/dnf.pid", "/run/dnf.pid", "/var/lib/rpm/.rpm.lock", "/var/lib/dnf/rpmdb_lock.pid")
    process_names = ("dnf", "dnf5", "yum", "rpm", "packagekitd", "dnfdragora", "rpm-ostree")

    def _dnf(self) -> str:
        return "dnf5" if self.have("dnf5") and not self.have("dnf") else "dnf"

    def package_checks(self) -> list[dict[str, Any]]:
        checks = []
        if self.have("rpm-ostree"):
            # Atomic desktops (Silverblue/Kinoite/Bazzite): rpm-ostree owns packages.
            checks.append(self.run(["rpm-ostree", "status"]))
        # -C: cache only, never refresh metadata or take the transaction lock.
        checks.append(self.run([self._dnf(), "-C", "-q", "check"]))
        checks.append(self.run([self._dnf(), "-C", "-q", "history", "list", "--reverse"],
                               mode="tail", max_lines=15))
        return checks

    def problems(self, checks: list[dict[str, Any]]) -> list[str]:
        problems = []
        for check in checks:
            cmd = check.get("command", "")
            if " check" in cmd and check.get("available"):
                if check.get("exit_code") not in (0, None) or check.get("stdout", "").strip():
                    problems.append("dnf check reports dependency/duplicate/obsoleted problems")
            if " history " in cmd and "*" in check.get("stdout", ""):
                problems.append("dnf history marks an incomplete transaction ('*'); "
                                "consider 'dnf history info' to inspect")
        return problems

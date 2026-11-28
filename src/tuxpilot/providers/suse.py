"""SUSE family: openSUSE Leap / Tumbleweed / MicroOS, SLES, SLED."""

from __future__ import annotations

from typing import Any

from tuxpilot.providers.base import DistroProvider, register_provider


@register_provider
class SuseProvider(DistroProvider):
    name = "suse"
    ids = ("opensuse", "opensuse-leap", "opensuse-tumbleweed", "opensuse-microos",
           "opensuse-slowroll", "sles", "sled", "suse")
    package_manager = "zypper/rpm"
    lock_files = ("/run/zypp.pid", "/var/run/zypp.pid")
    process_names = ("zypper", "packagekitd", "Zypp-main", "yast2")

    def package_checks(self) -> list[dict[str, Any]]:
        return [
            # --dry-run + --no-refresh: report what verify *would* do, change nothing.
            self.run(["zypper", "--non-interactive", "--no-refresh", "verify", "--dry-run"]),
            self.run(["zypper", "--non-interactive", "--no-refresh", "locks"], max_lines=50),
        ]

    def problems(self, checks: list[dict[str, Any]]) -> list[str]:
        problems = []
        verify = checks[0] if checks else {}
        out = verify.get("stdout", "")
        if verify.get("available") and ("Problem:" in out or verify.get("exit_code") not in (0, None)):
            if "Dependencies of all installed packages are satisfied" not in out:
                problems.append("zypper verify reports unsatisfied dependencies")
        return problems

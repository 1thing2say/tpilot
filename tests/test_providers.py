"""os-release parsing, distro provider auto-selection and read-only health checks."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from tuxpilot.providers import (
    ArchProvider,
    DebianProvider,
    DistroProvider,
    FedoraProvider,
    GenericLinuxProvider,
    SuseProvider,
    detect_provider,
    parse_os_release,
    read_os_release,
    register_provider,
)
from tuxpilot.providers import base as provider_base

OS_RELEASES = {
    "ubuntu": 'NAME="Ubuntu"\nID=ubuntu\nID_LIKE=debian\nPRETTY_NAME="Ubuntu 24.04.5 LTS"\nVERSION_ID="24.04"\n',
    "mint": 'NAME="Linux Mint"\nID=linuxmint\nID_LIKE="ubuntu debian"\nPRETTY_NAME="Linux Mint 22"\n',
    "debian": 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nID=debian\n',
    "pop": 'NAME="Pop!_OS"\nID=pop\nID_LIKE="ubuntu debian"\n',
    "fedora": 'NAME="Fedora Linux"\nID=fedora\nVERSION_ID=40\n',
    "rocky": 'NAME="Rocky Linux"\nID="rocky"\nID_LIKE="rhel centos fedora"\n',
    "rhel": 'NAME="Red Hat Enterprise Linux"\nID="rhel"\nID_LIKE="fedora"\n',
    "arch": 'NAME="Arch Linux"\nID=arch\nBUILD_ID=rolling\n',
    "endeavouros": 'NAME="EndeavourOS"\nID="endeavouros"\nID_LIKE="arch"\n',
    "manjaro": 'NAME="Manjaro Linux"\nID=manjaro\nID_LIKE=arch\n',
    "tumbleweed": 'NAME="openSUSE Tumbleweed"\nID="opensuse-tumbleweed"\nID_LIKE="opensuse suse"\n',
    "leap": 'NAME="openSUSE Leap"\nID="opensuse-leap"\nID_LIKE="suse opensuse"\n',
    "nixos": 'NAME=NixOS\nID=nixos\n',
    "unknown-like-debian": 'ID=mycustomdistro\nID_LIKE="debian"\n',
}
EXPECTED = {
    "ubuntu": DebianProvider, "mint": DebianProvider, "debian": DebianProvider, "pop": DebianProvider,
    "fedora": FedoraProvider, "rocky": FedoraProvider, "rhel": FedoraProvider,
    "arch": ArchProvider, "endeavouros": ArchProvider, "manjaro": ArchProvider,
    "tumbleweed": SuseProvider, "leap": SuseProvider,
    "nixos": GenericLinuxProvider, "unknown-like-debian": DebianProvider,
}


@pytest.mark.parametrize("name", sorted(OS_RELEASES))
def test_detect_provider(name: str) -> None:
    provider = detect_provider(parse_os_release(OS_RELEASES[name]))
    assert type(provider) is EXPECTED[name]


def test_parse_os_release_quoting_and_comments() -> None:
    text = (
        "# comment\n\n"
        'PRETTY_NAME="Fancy \\"Quoted\\" OS"\n'
        "ID='single'\n"
        "VERSION_ID=1.0\n"
        "BAD LINE WITHOUT EQUALS\n"
        "1INVALID=x\n"
        'HOME_URL="https://example.com/$path"\n'
    )
    data = parse_os_release(text)
    assert data["PRETTY_NAME"] == 'Fancy "Quoted" OS'
    assert data["ID"] == "single"
    assert data["VERSION_ID"] == "1.0"
    assert "1INVALID" not in data
    assert data["HOME_URL"] == "https://example.com/$path"


def test_read_os_release_fallback_and_missing(tmp_path: Path) -> None:
    second = tmp_path / "os-release"
    second.write_text("ID=arch\n")
    assert read_os_release([tmp_path / "missing", second]) == {"ID": "arch"}
    assert read_os_release([tmp_path / "missing"]) == {}
    assert type(detect_provider({})) is GenericLinuxProvider


def test_exact_id_beats_id_like() -> None:
    # A distro whose ID is "fedora" but ID_LIKE mentions debian must pick Fedora.
    provider = detect_provider({"ID": "fedora", "ID_LIKE": "debian"})
    assert isinstance(provider, FedoraProvider)


def test_detects_this_machine() -> None:
    provider = detect_provider()
    assert isinstance(provider, DistroProvider)
    assert provider.describe()["provider"] == provider.name


class FakeRunner:
    def __init__(self, responses: dict[str, dict[str, Any]]) -> None:
        self.responses = responses
        self.calls: list[list[str]] = []

    def __call__(self, argv: list[str], **kwargs: Any) -> dict[str, Any]:
        self.calls.append(argv)
        key = " ".join(argv)
        base = {"command": key, "available": True, "exit_code": 0, "stdout": "", "stderr": "",
                "truncated": False, "total_lines": 0}
        for prefix, override in self.responses.items():
            if key.startswith(prefix):
                return {**base, **override}
        return base


MUTATING_WORDS = {"install", "remove", "purge", "upgrade", "update", "-S", "-R", "-Syu", "--configure",
                  "dist-upgrade", "refresh", "rm", "in", "up", "dup"}


@pytest.mark.parametrize("cls", [DebianProvider, FedoraProvider, ArchProvider, SuseProvider, GenericLinuxProvider])
def test_provider_checks_are_read_only(cls: type[DistroProvider], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(DistroProvider, "have", staticmethod(lambda b: True))
    runner = FakeRunner({})
    report = cls({"ID": "x", "PRETTY_NAME": "X"}, runner).check_package_health()
    assert runner.calls, "provider ran no checks"
    for argv in runner.calls:
        assert not (set(argv[1:]) & MUTATING_WORDS), f"{cls.name} ran a mutating command: {argv}"
    assert {"provider", "healthy", "problems", "locks", "checks"} <= set(report)


def test_debian_reports_broken_state(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    updates = tmp_path / "updates"
    updates.mkdir()
    (updates / "0001").write_text("")
    monkeypatch.setattr(DebianProvider, "UPDATES_DIR", str(updates))
    runner = FakeRunner({
        "dpkg --audit": {"stdout": "The following packages are only half configured:\n foo\n"},
        "apt-get -s -q check": {"exit_code": 100, "stdout": "E: Unmet dependencies"},
        "apt-mark showhold": {"stdout": "nvidia-driver-535\n"},
    })
    report = DebianProvider({"ID": "ubuntu"}, runner).check_package_health()
    assert report["healthy"] is False
    joined = " ".join(report["problems"])
    assert "dpkg --audit" in joined and "broken dependencies" in joined
    assert "interrupted" in joined and "nvidia-driver-535" in joined


def test_debian_healthy(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(DebianProvider, "UPDATES_DIR", str(tmp_path / "nope"))
    monkeypatch.setattr(provider_base, "running_processes", lambda names: [])
    report = DebianProvider({"ID": "debian"}, FakeRunner({})).check_package_health()
    assert report["healthy"] is True and report["problems"] == []


def test_arch_detects_dependency_problems(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(provider_base, "running_processes", lambda names: [])
    runner = FakeRunner({"pacman -Dk": {"exit_code": 1, "stdout": "missing dependency"}})
    report = ArchProvider({"ID": "arch"}, runner).check_package_health()
    assert any("pacman -Dk" in p for p in report["problems"])


def test_busy_package_manager_is_reported(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(DebianProvider, "UPDATES_DIR", str(tmp_path / "nope"))
    monkeypatch.setattr(provider_base, "running_processes", lambda names: [{"pid": 42, "name": "apt"}])
    report = DebianProvider({"ID": "debian"}, FakeRunner({})).check_package_health()
    assert report["locks"]["busy"] is True
    assert any("currently running" in p for p in report["problems"])


def test_plugin_provider_registration() -> None:
    @register_provider
    class GentooProvider(DistroProvider):
        name = "gentoo-test"
        ids = ("gentoo",)
        package_manager = "portage"

        def package_checks(self) -> list[dict[str, Any]]:
            return []

    try:
        assert isinstance(detect_provider({"ID": "gentoo"}), GentooProvider)
        assert isinstance(detect_provider({"ID": "ubuntu", "ID_LIKE": "debian"}), DebianProvider)
    finally:
        provider_base._PROVIDERS.remove(GentooProvider)


def test_register_provider_rejects_non_providers() -> None:
    with pytest.raises(TypeError):
        register_provider(object)  # type: ignore[arg-type]

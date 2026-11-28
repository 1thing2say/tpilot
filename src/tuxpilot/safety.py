"""Safety primitives: command risk classifier, read-path policy, output truncation.

Design notes
------------
* The classifier is **advisory defence-in-depth**, not a sandbox. Pattern
  matching on shell text can always be evaded by a determined author; the human
  approval step is the real security boundary. The classifier exists so that:
    - unambiguous catastrophes (``rm -rf /``, ``mkfs`` on a disk, fork bombs,
      ``curl | sh``) are refused outright, even if a human clicks Approve, and
    - the risk badge shown to the human is computed by TuxPilot itself, never
      taken on trust from the LLM (the effective level is the max of the two).
* User configuration can only *add* restrictions (``extra_blocked_patterns``,
  ``extra_blocked_read_paths``); it cannot disable the built-in blocklist.
"""

from __future__ import annotations

import enum
import fnmatch
import logging
import os
import re
import shlex
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Iterable, Literal, Sequence

if TYPE_CHECKING:
    from tuxpilot.config import Config

log = logging.getLogger(__name__)

# --------------------------------------------------------------------------- #
# Output truncation (LLM context guardrail)
# --------------------------------------------------------------------------- #

DEFAULT_MAX_BYTES = 32 * 1024
DEFAULT_MAX_LINES = 200


@dataclass(slots=True)
class TruncatedText:
    text: str
    truncated: bool
    total_lines: int
    total_bytes: int
    shown_lines: int

    def as_dict(self, key: str = "output") -> dict[str, Any]:
        return {
            key: self.text,
            "truncated": self.truncated,
            "total_lines": self.total_lines,
            "total_bytes": self.total_bytes,
            "shown_lines": self.shown_lines,
        }


def truncate_text(
    text: str | bytes | None,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_lines: int = DEFAULT_MAX_LINES,
    mode: Literal["head", "tail"] = "head",
) -> TruncatedText:
    """Bound ``text`` to ``max_lines`` lines and ``max_bytes`` UTF-8 bytes.

    ``mode="tail"`` keeps the *end* of the text (best for logs, where the most
    recent lines matter). Never splits a multi-byte UTF-8 character.
    """
    if text is None:
        text = ""
    if isinstance(text, bytes):
        text = text.decode("utf-8", errors="replace")
    max_bytes = max(1, int(max_bytes))
    max_lines = max(1, int(max_lines))

    lines = text.splitlines(keepends=True)
    total_lines = len(lines)
    total_bytes = len(text.encode("utf-8", errors="replace"))
    truncated = False

    if total_lines > max_lines:
        lines = lines[:max_lines] if mode == "head" else lines[-max_lines:]
        truncated = True
    out = "".join(lines)

    encoded = out.encode("utf-8", errors="replace")
    if len(encoded) > max_bytes:
        truncated = True
        if mode == "head":
            cut = encoded[:max_bytes].decode("utf-8", errors="ignore")
            # Prefer ending on a line boundary when one is reasonably close.
            nl = cut.rfind("\n")
            if nl >= len(cut) // 2:
                cut = cut[: nl + 1]
        else:
            cut = encoded[-max_bytes:].decode("utf-8", errors="ignore")
            nl = cut.find("\n")
            if 0 <= nl <= len(cut) // 2:
                cut = cut[nl + 1 :]
        out = cut

    return TruncatedText(
        text=out,
        truncated=truncated,
        total_lines=total_lines,
        total_bytes=total_bytes,
        shown_lines=len(out.splitlines()),
    )


def _limits(cfg: Config | None) -> tuple[int, int]:
    if cfg is None:
        return DEFAULT_MAX_BYTES, DEFAULT_MAX_LINES
    return cfg.max_output_bytes, cfg.max_output_lines


def run_command(
    argv: Sequence[str],
    *,
    cfg: Config | None = None,
    timeout: float | None = None,
    mode: Literal["head", "tail"] = "head",
    max_bytes: int | None = None,
    max_lines: int | None = None,
) -> dict[str, Any]:
    """Run a read-only diagnostic command with ``shell=False`` and bounded output.

    Never raises for missing binaries, timeouts or non-zero exits: those are
    reported as structured data so the LLM can reason about them.
    stdin is always /dev/null so a child can never consume the MCP stdio stream.
    """
    argv = [str(a) for a in argv]
    default_bytes, default_lines = _limits(cfg)
    max_bytes = max_bytes or default_bytes
    max_lines = max_lines or default_lines
    if timeout is None:
        timeout = cfg.command_timeout_sec if cfg is not None else 20.0

    result: dict[str, Any] = {
        "command": shlex.join(argv),
        "available": True,
        "exit_code": None,
        "stdout": "",
        "stderr": "",
        "truncated": False,
        "total_lines": 0,
        "timed_out": False,
    }
    if not argv or shutil.which(argv[0]) is None:
        result["available"] = False
        result["error"] = f"{argv[0] if argv else '<empty>'}: command not found"
        return result

    env = dict(os.environ)
    env.update({"LC_ALL": "C.UTF-8", "LANG": "C.UTF-8", "SYSTEMD_PAGER": "", "PAGER": "cat"})
    env.pop("SYSTEMD_COLORS", None)
    try:
        proc = subprocess.run(
            argv,
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout,
            env=env,
            check=False,
        )
        stdout_b, stderr_b, code = proc.stdout, proc.stderr, proc.returncode
    except subprocess.TimeoutExpired as exc:
        stdout_b, stderr_b, code = exc.stdout or b"", exc.stderr or b"", None
        result["timed_out"] = True
        result["error"] = f"timed out after {timeout:g}s"
    except OSError as exc:
        result["available"] = False
        result["error"] = str(exc)
        return result

    out = truncate_text(stdout_b, max_bytes, max_lines, mode)
    # stderr gets a quarter of the budget: it is usually short and secondary.
    err = truncate_text(stderr_b, max(1024, max_bytes // 4), max(10, max_lines // 4), "tail")
    result.update(
        exit_code=code,
        stdout=out.text,
        stderr=err.text,
        truncated=out.truncated or err.truncated,
        total_lines=out.total_lines,
    )
    return result


def bound_json_payload(payload: Any, max_bytes: int) -> Any:
    """Last-resort guardrail for tool results (applied by the registry).

    Long string fields are truncated individually; this keeps the structure
    intact so the LLM still gets valid, navigable JSON.
    """
    import json

    def size(obj: Any) -> int:
        return len(json.dumps(obj, default=str, ensure_ascii=False).encode("utf-8"))

    if size(payload) <= max_bytes:
        return payload

    budget = max(512, max_bytes // 8)

    def shrink(obj: Any) -> Any:
        if isinstance(obj, str):
            if len(obj.encode("utf-8")) > budget:
                return truncate_text(obj, budget, 10**9).text + "\n[... truncated by TuxPilot ...]"
            return obj
        if isinstance(obj, dict):
            return {k: shrink(v) for k, v in obj.items()}
        if isinstance(obj, (list, tuple)):
            items = [shrink(v) for v in obj]
            if len(items) > 200:
                items = items[:200] + [f"[... {len(obj) - 200} more items truncated ...]"]
            return items
        return obj

    shrunk = shrink(payload)
    if isinstance(shrunk, dict):
        shrunk["_tuxpilot_truncated"] = True
    if size(shrunk) > max_bytes:
        text = json.dumps(shrunk, default=str, ensure_ascii=False)
        return {
            "_tuxpilot_truncated": True,
            "partial_json": truncate_text(text, max_bytes - 256, 10**9).text,
        }
    return shrunk


# --------------------------------------------------------------------------- #
# Command risk classifier
# --------------------------------------------------------------------------- #


class RiskLevel(enum.IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    BLOCKED = 4

    @classmethod
    def parse(cls, value: str | RiskLevel) -> RiskLevel:
        if isinstance(value, RiskLevel):
            return value
        try:
            return cls[str(value).strip().upper()]
        except KeyError:
            raise ValueError(f"invalid risk level {value!r}; expected LOW, MEDIUM or HIGH") from None


@dataclass(slots=True)
class RiskAssessment:
    level: RiskLevel = RiskLevel.LOW
    reasons: list[str] = field(default_factory=list)
    needs_root: bool = False

    @property
    def blocked(self) -> bool:
        return self.level is RiskLevel.BLOCKED

    def bump(self, level: RiskLevel, reason: str) -> None:
        if level > self.level:
            self.level = level
        if reason and reason not in self.reasons:
            self.reasons.append(reason)

    def to_dict(self) -> dict[str, Any]:
        return {
            "level": self.level.name,
            "reasons": list(self.reasons),
            "needs_root": self.needs_root,
            "blocked": self.blocked,
        }


CRITICAL_PATHS = frozenset(
    {
        "/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib32", "/lib64",
        "/libx32", "/opt", "/proc", "/root", "/run", "/sbin", "/srv", "/sys", "/usr",
        "/var", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/lib64", "/usr/local",
        "/usr/share", "/var/lib", "/efi", "/boot/efi",
        "~", "$HOME", "${HOME}",
    }
)
BLOCK_DEVICE_RE = re.compile(
    r"^/dev/(?:sd[a-z]+\d*|hd[a-z]+\d*|vd[a-z]+\d*|xvd[a-z]+\d*|nvme\d+n\d+(?:p\d+)?|"
    r"mmcblk\d+(?:p\d+)?|md\d+|dm-\d+|mapper/\S+|disk/\S+|loop\d+)$"
)
# Wrappers that do not change what the wrapped command does.
WRAPPERS = frozenset(
    {"sudo", "doas", "env", "nice", "ionice", "nohup", "time", "command", "exec",
     "stdbuf", "timeout", "builtin", "busybox", "chrt", "taskset", "unbuffer"}
)
ROOT_PREFIXES = ("/etc/", "/usr/", "/boot/", "/opt/", "/var/lib/", "/var/cache/", "/lib/", "/srv/")
ROOT_PREFIXES_EXACT = ("/etc", "/usr", "/boot", "/opt")
SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "fish", "csh", "tcsh", "busybox"})
SEPARATORS = frozenset({";", "&&", "||", "|", "&", "|&", ";;", "\n", "(", ")"})
REDIRECTS = frozenset({">", ">>", ">|", "&>", "&>>", ">&"})

_RAW_BLOCKED: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r":\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:"), "fork bomb"),
    (re.compile(r"\b(\w+)\s*\(\s*\)\s*\{[^}]*\b\1\s*\|\s*\1\s*&"), "fork bomb"),
    (
        re.compile(r"\b(?:curl|wget|fetch|aria2c)\b[^|;&\n]*\|\s*(?:sudo\s+|doas\s+)?(?:\S*/)?(?:ba|z|da|k|fi)?sh\b"),
        "pipes downloaded content straight into a shell (unreviewable remote code)",
    ),
    (
        re.compile(r"(?:ba|z|da|k)?sh\s+(?:-\w+\s+)*<\s*\(\s*(?:curl|wget)\b"),
        "executes downloaded content via process substitution",
    ),
    (
        re.compile(r"(?:ba|z|da|k)?sh\s+-c\s+[\"']?\$\(\s*(?:curl|wget)\b"),
        "executes downloaded content via command substitution",
    ),
    (
        re.compile(r"\bbase64\s+(?:-d|--decode)\b[^|;&\n]*\|\s*(?:sudo\s+)?(?:\S*/)?(?:ba|z|da|k)?sh\b"),
        "executes obfuscated (base64-decoded) content",
    ),
    (re.compile(r"(?<![<>])>\s*/dev/(?:sd|hd|vd|xvd|nvme|mmcblk)\w*"), "overwrites a raw block device"),
    (re.compile(r"\bof=/dev/(?:sd|hd|vd|xvd|nvme|mmcblk|md|dm-|mapper/|disk/)"), "dd onto a raw block device"),
    (re.compile(r"/proc/sysrq-trigger"), "writes to the kernel SysRq trigger (instant crash/reboot)"),
    (re.compile(r"--no-preserve-root"), "uses --no-preserve-root"),
    (re.compile(r"\bkill\s+-(?:9|KILL|SIGKILL)\s+(?:-1|1)\b"), "kills init / every process"),
    (
        re.compile(r">\s*/etc/(?:passwd|shadow|group|gshadow|sudoers)\b(?!\.)"),
        "overwrites a core account/authorization database",
    ),
]

_MKFS_RE = re.compile(r"^(?:mkfs(?:\.\w+)?|mke2fs|mkswap|mkntfs|mkdosfs|wipefs|blkdiscard)$")
_PKG_REMOVE = {
    "apt": {"remove", "purge", "autoremove"},
    "apt-get": {"remove", "purge", "autoremove"},
    "aptitude": {"remove", "purge"},
    "dnf": {"remove", "erase", "autoremove"},
    "dnf5": {"remove", "erase", "autoremove"},
    "yum": {"remove", "erase", "autoremove"},
    "zypper": {"remove", "rm"},
}
_PKG_INSTALL = {
    "apt": {"install", "reinstall", "upgrade", "full-upgrade", "dist-upgrade", "update"},
    "apt-get": {"install", "reinstall", "upgrade", "dist-upgrade", "update"},
    "aptitude": {"install", "upgrade", "full-upgrade", "update"},
    "dnf": {"install", "reinstall", "upgrade", "update", "downgrade", "distro-sync", "swap"},
    "dnf5": {"install", "reinstall", "upgrade", "downgrade", "distro-sync", "swap"},
    "yum": {"install", "reinstall", "update", "upgrade", "downgrade"},
    "zypper": {"install", "in", "update", "up", "dist-upgrade", "dup", "patch"},
    "flatpak": {"install", "update", "uninstall"},
    "snap": {"install", "refresh", "remove"},
}
ESSENTIAL_PACKAGES = frozenset(
    {"systemd", "libc6", "glibc", "coreutils", "bash", "sudo", "polkit", "policykit-1",
     "python3", "apt", "dpkg", "dnf", "rpm", "pacman", "zypper", "linux-image-generic",
     "linux", "kernel", "kernel-core", "grub2", "grub", "grub-pc", "grub-efi-amd64",
     "util-linux", "base", "filesystem", "init", "systemd-sysv", "network-manager",
     "networkmanager", "openssh-server", "login", "passwd", "shadow-utils"}
)
_CRITICAL_UNITS_RE = re.compile(
    r"^(?:systemd-logind|dbus|dbus-broker|gdm|gdm3|sddm|lightdm|display-manager|"
    r"polkit|NetworkManager|systemd-networkd|systemd-resolved|sshd|ssh|"
    r"systemd-journald|udev|systemd-udevd)(?:\.service)?$"
)


def compile_patterns(patterns: Iterable[str]) -> list[re.Pattern[str]]:
    compiled = []
    for pattern in patterns:
        try:
            compiled.append(re.compile(pattern))
        except re.error as exc:
            from tuxpilot.config import ConfigError

            raise ConfigError(f"invalid extra_blocked_patterns regex {pattern!r}: {exc}") from exc
    return compiled


def _tokenize(line: str) -> tuple[list[str], bool]:
    """Quote-aware tokenization that keeps shell operators as separate tokens."""
    lexer = shlex.shlex(line, posix=True, punctuation_chars=";&|()<>")
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        return list(lexer), True
    except ValueError:
        return line.split(), False


def _segments(tokens: list[str]) -> list[list[str]]:
    segments: list[list[str]] = [[]]
    for tok in tokens:
        if tok in SEPARATORS:
            if segments[-1]:
                segments.append([])
        else:
            segments[-1].append(tok)
    return [s for s in segments if s]


# Wrapper options that consume the following word, and how many leading
# positional arguments a wrapper takes before the wrapped command.
_WRAPPER_OPTS_WITH_VALUE: dict[str, frozenset[str]] = {
    "sudo": frozenset({"-u", "-g", "-h", "-p", "-C", "-D", "-U", "-r", "-t", "-T", "--user",
                       "--group", "--host", "--prompt", "--chdir", "--role", "--type", "--other-user"}),
    "doas": frozenset({"-u", "-C"}),
    "pkexec": frozenset({"--user"}),
    "run0": frozenset({"-u", "--user", "-g", "--group", "-D", "--chdir", "--setenv", "--property"}),
    "env": frozenset({"-u", "--unset", "-C", "--chdir"}),
    "nice": frozenset({"-n", "--adjustment"}),
    "ionice": frozenset({"-c", "-n", "-p", "-P", "-u", "--class", "--classdata"}),
    "timeout": frozenset({"-s", "--signal", "-k", "--kill-after"}),
    "stdbuf": frozenset({"-i", "-o", "-e"}),
    "chrt": frozenset(),
    "taskset": frozenset({"-c", "--cpu-list"}),
}
_WRAPPER_POSITIONALS = {"timeout": 1, "chrt": 1, "taskset": 1}


def _strip_wrappers(argv: list[str]) -> tuple[list[str], bool]:
    """Drop sudo/env/nice/... prefixes. Returns (argv, saw_privilege_wrapper)."""
    privileged = False
    i = 0
    while i < len(argv):
        word = os.path.basename(argv[i])
        if re.match(r"^\w+=", argv[i]):  # leading FOO=bar assignment
            i += 1
            continue
        if word not in WRAPPERS and word not in ("pkexec", "run0"):
            break
        if word in ("sudo", "doas", "pkexec", "run0"):
            privileged = True
        with_value = _WRAPPER_OPTS_WITH_VALUE.get(word, frozenset())
        i += 1
        while i < len(argv):
            arg = argv[i]
            if arg == "--":
                i += 1
                break
            if arg in with_value:
                i += 2
            elif arg.startswith("-") and len(arg) > 1:
                i += 1  # flag, --opt=value, or legacy "nice -10"
            elif word == "env" and re.match(r"^\w+=", arg):
                i += 1
            else:
                break
        if word == "taskset" and i < len(argv) and argv[i - 1] in with_value:
            pass  # -c LIST already consumed the mask
        else:
            i += _WRAPPER_POSITIONALS.get(word, 0)
    return argv[i:], privileged


def _norm_target(arg: str) -> str:
    if arg in ("~", "~/", "$HOME", "$HOME/", "${HOME}", "${HOME}/"):
        return "~"
    if arg.startswith("/"):
        normalized = os.path.normpath(arg)
        return "/" if normalized.startswith("//") else normalized
    return arg


def _is_critical_target(arg: str) -> bool:
    target = _norm_target(arg)
    if target in CRITICAL_PATHS:
        return True
    for suffix in ("/*", "/.*", "/{*,.*}"):
        if arg.endswith(suffix):
            parent = _norm_target(arg[: -len(suffix)] or "/")
            if parent in CRITICAL_PATHS or parent == "":
                return True
    if re.fullmatch(r"/home/[^/]+/?", arg):
        return True
    return False


def _short_flags(args: list[str]) -> set[str]:
    flags: set[str] = set()
    for arg in args:
        if arg.startswith("--"):
            flags.add(arg)
        elif arg.startswith("-") and len(arg) > 1:
            flags.update(f"-{c}" for c in arg[1:])
    return flags


def _writes_root_path(path: str) -> bool:
    p = _norm_target(path)
    return p.startswith(ROOT_PREFIXES) or p in ROOT_PREFIXES_EXACT


def _classify_segment(argv: list[str], risk: RiskAssessment) -> None:
    argv, privileged = _strip_wrappers(argv)
    if privileged:
        risk.needs_root = True
    if not argv:
        return
    cmd = os.path.basename(argv[0])
    args = argv[1:]
    flags = _short_flags(args)
    positional = [a for a in args if not a.startswith("-")]

    # Nested shells: classify the inline script recursively.
    if cmd in SHELLS and "-c" in args:
        idx = args.index("-c")
        if idx + 1 < len(args):
            inner = classify_commands([args[idx + 1]])
            for reason in inner.reasons:
                risk.bump(inner.level, reason)
            risk.bump(inner.level, "")
            risk.needs_root |= inner.needs_root
        return
    if cmd == "eval":
        risk.bump(RiskLevel.HIGH, "uses eval (dynamic code that cannot be reviewed statically)")
    if cmd in ("xargs", "parallel", "watch", "flock", "setsid", "unshare", "nsenter", "firejail"):
        # Skip the launcher's own options; everything after is the real command.
        j = 0
        takes_value = {"-I", "-i", "-n", "-P", "-L", "-s", "-d", "-E", "-a", "--arg-file", "-j",
                       "--jobs", "-w", "-c", "-t", "--target"}
        while j < len(args) and args[j].startswith("-"):
            j += 2 if args[j] in takes_value else 1
        if cmd == "flock" and j < len(args):
            j += 1  # lock file
        if j < len(args):
            _classify_segment(args[j:], risk)

    if cmd == "rm":
        recursive = bool(flags & {"-r", "-R", "--recursive"})
        if recursive and any(_is_critical_target(a) for a in positional):
            risk.bump(RiskLevel.BLOCKED, f"recursive delete of a critical path: {shlex.join(argv)}")
        elif recursive and any(a in ("*", ".", "..", "./*", "../*") or "$" in a for a in positional):
            risk.bump(RiskLevel.HIGH, "recursive delete with a glob/variable target")
        elif recursive:
            risk.bump(RiskLevel.HIGH, "recursive delete")
        else:
            risk.bump(RiskLevel.MEDIUM, "deletes files")
        if any(_writes_root_path(a) for a in positional):
            risk.needs_root = True
    elif _MKFS_RE.match(cmd):
        risk.bump(RiskLevel.BLOCKED, f"{cmd} destroys filesystems/data")
    elif cmd == "shred" and any(a.startswith("/dev/") for a in positional):
        risk.bump(RiskLevel.BLOCKED, "shred on a device")
    elif cmd in ("sgdisk", "gdisk") and flags & {"-Z", "--zap-all", "-o", "--clear"}:
        risk.bump(RiskLevel.BLOCKED, "wipes partition tables")
    elif cmd == "dd":
        risk.bump(RiskLevel.HIGH, "dd writes raw data")
        risk.needs_root = True
    elif cmd in ("chmod", "chown", "chgrp", "setfacl"):
        recursive = bool(flags & {"-R", "--recursive"})
        targets = positional[1:] if cmd != "setfacl" else positional
        if recursive and any(_is_critical_target(a) for a in targets):
            risk.bump(RiskLevel.BLOCKED, f"recursive permission/ownership change on a critical path: {shlex.join(argv)}")
        elif recursive:
            risk.bump(RiskLevel.HIGH, f"recursive {cmd}")
        else:
            risk.bump(RiskLevel.MEDIUM, f"changes file permissions/ownership ({cmd})")
        if cmd in ("chown", "chgrp") or any(_writes_root_path(a) for a in targets):
            risk.needs_root = True
    elif cmd == "mv" and positional and any(_is_critical_target(a) for a in positional[:-1]):
        risk.bump(RiskLevel.BLOCKED, "moves a critical system directory")
    elif cmd in ("mv", "cp", "install", "ln", "truncate", "touch", "mkdir", "rmdir", "rsync"):
        risk.bump(RiskLevel.MEDIUM, f"modifies files ({cmd})")
        if any(_writes_root_path(a) for a in positional):
            risk.needs_root = True
    elif cmd in ("sed", "perl") and (flags & {"-i", "--in-place"} or any(a.startswith("-i") for a in args)):
        risk.bump(RiskLevel.MEDIUM, f"edits files in place ({cmd} -i)")
        if any(_writes_root_path(a) for a in positional):
            risk.needs_root = True
            if any(_norm_target(a) in ("/etc/fstab", "/etc/default/grub", "/etc/crypttab") for a in positional):
                risk.bump(RiskLevel.HIGH, "edits boot-critical configuration")
    elif cmd == "tee":
        targets = [a for a in positional]
        if targets:
            risk.bump(RiskLevel.MEDIUM, "writes files (tee)")
            for t in targets:
                _check_write_target(t, risk)
    elif cmd in ("systemctl",):
        _classify_systemctl(args, risk)
    elif cmd in ("reboot", "poweroff", "shutdown", "halt"):
        risk.bump(RiskLevel.HIGH, "reboots or powers off the machine")
        risk.needs_root = True
    elif cmd in ("init", "telinit") and positional and positional[0] in ("0", "6", "1", "S", "s"):
        risk.bump(RiskLevel.HIGH, "changes runlevel (reboot/halt/single-user)")
        risk.needs_root = True
    elif cmd in _PKG_REMOVE or cmd in _PKG_INSTALL:
        _classify_pkg(cmd, positional, args, risk)
    elif cmd in ("pacman", "yay", "paru"):
        _classify_pacman(cmd, args, positional, risk)
    elif cmd in ("rpm",) and flags & {"-e", "--erase"}:
        risk.bump(RiskLevel.HIGH, "removes packages (rpm -e)")
        if "--nodeps" in args:
            risk.bump(RiskLevel.HIGH, "ignores dependencies (--nodeps)")
        risk.needs_root = True
    elif cmd in ("dpkg",):
        if flags & {"-r", "-P", "--remove", "--purge"}:
            risk.bump(RiskLevel.HIGH, "removes packages (dpkg)")
        elif flags & {"-i", "--install", "--configure", "-a"}:
            risk.bump(RiskLevel.MEDIUM, "installs/configures packages (dpkg)")
        if any(a.startswith("--force") for a in args):
            risk.bump(RiskLevel.HIGH, "forces dpkg past safety checks")
        if flags & {"-r", "-P", "-i", "--remove", "--purge", "--install", "--configure", "-a"}:
            risk.needs_root = True
    elif cmd in ("pip", "pip3") and "install" in positional:
        risk.bump(RiskLevel.MEDIUM, "installs Python packages")
        if "--break-system-packages" in args:
            risk.bump(RiskLevel.HIGH, "pip --break-system-packages can break the distro's Python")
    elif cmd in ("fdisk", "parted", "sfdisk", "cfdisk", "cryptsetup", "lvremove", "vgremove",
                 "pvremove", "lvreduce", "resize2fs", "mdadm", "zpool", "btrfs", "e2fsck",
                 "fsck", "xfs_repair", "tune2fs"):
        risk.bump(RiskLevel.HIGH, f"{cmd} manipulates disks/filesystems")
        risk.needs_root = True
    elif cmd in ("grub-install", "update-grub", "grub-mkconfig", "grub2-mkconfig", "efibootmgr",
                 "mkinitcpio", "dracut", "update-initramfs", "bootctl", "kernel-install"):
        risk.bump(RiskLevel.HIGH, f"{cmd} changes the boot chain")
        risk.needs_root = True
    elif cmd in ("iptables", "ip6tables", "nft", "ufw", "firewall-cmd"):
        if flags & {"-F", "--flush", "-X", "-P"} or "flush" in positional or "disable" in positional \
                or "reset" in positional or "--panic-on" in args:
            risk.bump(RiskLevel.HIGH, "flushes/disables firewall rules (possible lockout or exposure)")
        else:
            risk.bump(RiskLevel.MEDIUM, "changes firewall configuration")
        if not (cmd == "ufw" and positional[:1] == ["status"]) and not (
            cmd == "firewall-cmd" and args[:1] in (["--state"], ["--list-all"])
        ):
            risk.needs_root = True
    elif cmd in ("userdel", "usermod", "useradd", "groupdel", "passwd", "chpasswd", "visudo", "gpasswd"):
        level = RiskLevel.HIGH if cmd in ("userdel", "groupdel", "passwd", "chpasswd") else RiskLevel.MEDIUM
        risk.bump(level, f"{cmd} changes user accounts/authentication")
        risk.needs_root = True
    elif cmd in ("modprobe", "rmmod", "insmod"):
        level = RiskLevel.HIGH if (cmd == "rmmod" or "-r" in flags) else RiskLevel.MEDIUM
        risk.bump(level, f"{cmd} changes loaded kernel modules")
        risk.needs_root = True
    elif cmd in ("mount", "umount", "swapon", "swapoff"):
        if positional or flags - {"-l", "--list"}:
            risk.bump(RiskLevel.MEDIUM, f"{cmd} changes mounts")
            risk.needs_root = True
    elif cmd == "sysctl" and (flags & {"-w", "--write", "-p", "--load", "--system"} or any("=" in a for a in positional)):
        risk.bump(RiskLevel.MEDIUM, "changes kernel parameters (sysctl)")
        risk.needs_root = True
    elif cmd in ("kill", "pkill", "killall"):
        risk.bump(RiskLevel.MEDIUM, "terminates processes")
    elif cmd == "crontab" and "-r" in flags:
        risk.bump(RiskLevel.HIGH, "deletes the entire crontab")
    elif cmd == "find" and ("-delete" in args or ("-exec" in args and "rm" in args)):
        if positional and _is_critical_target(positional[0]):
            risk.bump(RiskLevel.HIGH, "find-and-delete rooted at a critical path")
        else:
            risk.bump(RiskLevel.MEDIUM, "find-and-delete")
    elif cmd == "journalctl" and any(a.startswith("--vacuum") or a in ("--rotate", "--flush") for a in args):
        risk.bump(RiskLevel.MEDIUM, "rotates/deletes journal files")
        risk.needs_root = True
    elif cmd in ("hostnamectl", "timedatectl", "localectl") and positional and positional[0].startswith("set"):
        risk.bump(RiskLevel.MEDIUM, f"{cmd} changes system settings")
        risk.needs_root = True
    elif cmd in ("nmcli",) and positional[:1] and positional[0] in ("connection", "con", "c", "device", "dev", "d", "radio", "networking", "general") \
            and any(v in positional for v in ("delete", "down", "modify", "off", "disconnect", "add", "up", "reload")):
        risk.bump(RiskLevel.MEDIUM, "changes network configuration (may drop connectivity)")


def _classify_systemctl(args: list[str], risk: RiskAssessment) -> None:
    user_mode = "--user" in args
    positional = [a for a in args if not a.startswith("-")]
    verb = positional[0] if positional else "status"
    units = positional[1:]
    read_only = {"status", "show", "cat", "list-units", "list-unit-files", "list-timers",
                 "list-dependencies", "is-active", "is-enabled", "is-failed", "help", "--failed"}
    if verb in read_only:
        return
    if verb in ("reboot", "poweroff", "halt", "kexec", "suspend", "hibernate", "rescue", "emergency", "soft-reboot"):
        risk.bump(RiskLevel.HIGH, f"systemctl {verb} interrupts the running system")
    elif verb == "isolate":
        risk.bump(RiskLevel.HIGH, "systemctl isolate switches the system target")
    elif verb in ("stop", "disable", "mask", "kill") and any(_CRITICAL_UNITS_RE.match(u) for u in units):
        risk.bump(RiskLevel.HIGH, f"systemctl {verb} on a session/network-critical unit")
    elif verb in ("stop", "disable", "mask", "kill"):
        risk.bump(RiskLevel.MEDIUM, f"systemctl {verb}")
    elif verb in ("start", "restart", "reload", "try-restart", "reload-or-restart", "enable",
                  "unmask", "daemon-reload", "reset-failed", "edit", "set-property", "preset", "revert"):
        level = RiskLevel.LOW if verb == "reset-failed" else RiskLevel.MEDIUM
        if verb in ("restart", "stop") and any(_CRITICAL_UNITS_RE.match(u) for u in units):
            level = RiskLevel.HIGH
        risk.bump(level, f"systemctl {verb}" + (" (user unit)" if user_mode else ""))
    else:
        risk.bump(RiskLevel.MEDIUM, f"systemctl {verb}")
    if not user_mode:
        risk.needs_root = True


def _classify_pkg(cmd: str, positional: list[str], args: list[str], risk: RiskAssessment) -> None:
    verb = positional[0] if positional else ""
    pkgs = positional[1:]
    if verb in _PKG_REMOVE.get(cmd, set()) or (cmd in ("flatpak", "snap") and verb in ("uninstall", "remove")):
        risk.bump(RiskLevel.HIGH, f"removes packages ({cmd} {verb})")
        essential = sorted(set(p.split(":")[0].split("=")[0] for p in pkgs) & ESSENTIAL_PACKAGES)
        if essential:
            risk.bump(RiskLevel.HIGH, f"removes essential packages: {', '.join(essential)}")
    elif verb in _PKG_INSTALL.get(cmd, set()):
        risk.bump(RiskLevel.MEDIUM, f"installs/upgrades packages ({cmd} {verb})")
    else:
        return
    if any(a in ("--allow-remove-essential", "--force-yes", "--allow-downgrades", "--nobest") for a in args):
        risk.bump(RiskLevel.HIGH, "bypasses package-manager safety checks")
    if cmd not in ("flatpak",) or "--system" in args:
        risk.needs_root = True


def _classify_pacman(cmd: str, args: list[str], positional: list[str], risk: RiskAssessment) -> None:
    op = next((a for a in args if a.startswith("-") and not a.startswith("--")), "")
    long_ops = {a for a in args if a.startswith("--")}
    if op.startswith("-R") or "--remove" in long_ops:
        risk.bump(RiskLevel.HIGH, f"removes packages ({cmd} {op})")
        if op.count("d") >= 2 or "--nodeps" in long_ops:
            risk.bump(RiskLevel.HIGH, "skips dependency checks (-dd)")
        essential = sorted(set(positional) & ESSENTIAL_PACKAGES)
        if essential:
            risk.bump(RiskLevel.HIGH, f"removes essential packages: {', '.join(essential)}")
    elif op.startswith("-S") or op.startswith("-U") or "--sync" in long_ops:
        if "y" in op and "u" not in op and positional:
            risk.bump(RiskLevel.HIGH, "partial upgrade (-Sy without -u) is unsupported on Arch and can break the system")
        elif op.startswith(("-Ss", "-Si", "-Sl", "-Sg")) or op in ("-Sw",):
            return
        else:
            risk.bump(RiskLevel.MEDIUM, f"installs/upgrades packages ({cmd} {op})")
    else:
        return
    if "--overwrite" in " ".join(args):
        risk.bump(RiskLevel.HIGH, "--overwrite clobbers files owned by other packages")
    if cmd == "pacman":
        risk.needs_root = True


def _check_write_target(target: str, risk: RiskAssessment) -> None:
    if target in ("/dev/null", "/dev/stdout", "/dev/stderr") or target.startswith("/dev/fd/"):
        return
    norm = _norm_target(target)
    if BLOCK_DEVICE_RE.match(norm):
        risk.bump(RiskLevel.BLOCKED, f"writes directly to block device {norm}")
        return
    if norm in ("/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/sudoers"):
        risk.bump(RiskLevel.HIGH, f"writes to {norm} (use the dedicated tools instead)")
    elif norm in ("/etc/fstab", "/etc/crypttab", "/etc/default/grub") or norm.startswith(("/boot/", "/etc/sudoers.d/")):
        risk.bump(RiskLevel.HIGH, f"writes boot/authorization-critical file {norm}")
    elif norm.startswith(("/proc/", "/sys/")):
        risk.bump(RiskLevel.MEDIUM, f"writes kernel tunable {norm}")
        risk.needs_root = True
    else:
        risk.bump(RiskLevel.MEDIUM, f"writes file {target}")
    if _writes_root_path(norm):
        risk.needs_root = True


def classify_commands(
    commands: Sequence[str],
    extra_blocked: Sequence[re.Pattern[str] | str] = (),
) -> RiskAssessment:
    """Assess a list of shell command lines. Never raises."""
    risk = RiskAssessment()
    patterns = [p if isinstance(p, re.Pattern) else re.compile(p) for p in extra_blocked]
    script = "\n".join(commands)

    for pattern in patterns:
        if pattern.search(script):
            risk.bump(RiskLevel.BLOCKED, f"matches user-blocked pattern {pattern.pattern!r}")

    # Classify line by line: a multi-line item (e.g. the UI's edited buffer)
    # must never be tokenized as one command, or "echo x\nrm -rf /" would
    # look like a harmless echo.
    lines = [ln for item in commands for ln in item.splitlines()]
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        for regex, reason in _RAW_BLOCKED:
            if regex.search(stripped):
                risk.bump(RiskLevel.BLOCKED, reason)

        tokens, parsed = _tokenize(stripped)
        if not parsed:
            risk.bump(RiskLevel.MEDIUM, "could not parse shell quoting; review carefully")

        # Redirection targets.
        for i, tok in enumerate(tokens):
            if tok in REDIRECTS and i + 1 < len(tokens):
                _check_write_target(tokens[i + 1], risk)
            elif tok == ">" and i + 1 < len(tokens) and tokens[i + 1] == "&":
                continue
        if "$(" in stripped or "`" in stripped:
            risk.bump(RiskLevel.MEDIUM, "uses command substitution")

        for segment in _segments(tokens):
            _classify_segment(segment, risk)
    return risk


def assess_proposal(
    commands: Sequence[str],
    claimed_level: str | RiskLevel,
    claimed_root: bool,
    cfg: Config | None = None,
) -> RiskAssessment:
    """Combine the LLM's claim with TuxPilot's own analysis (max wins)."""
    extra = compile_patterns(cfg.extra_blocked_patterns) if cfg is not None else []
    risk = classify_commands(commands, extra)
    claimed = RiskLevel.parse(claimed_level)
    if claimed > risk.level:
        risk.level = claimed
        risk.reasons.append(f"LLM rated this {claimed.name}")
    risk.needs_root = risk.needs_root or bool(claimed_root)
    return risk


MAX_COMMANDS = 64
_SUDO_PREFIX_RE = re.compile(r"^([ \t]*)(?:sudo|doas)[ \t]+(?=[^\s-])", re.MULTILINE)
MAX_COMMAND_CHARS = 8192
MAX_SCRIPT_CHARS = 64 * 1024


def normalize_commands(commands: Sequence[str]) -> tuple[list[str], bool]:
    """Validate and normalize proposed command lines.

    Strips a leading ``sudo``/``doas`` (TuxPilot elevates via pkexec instead) and
    reports whether it did so, so the caller can force ``requires_root`` and tell
    the human. Raises ValueError for unusable input.
    """
    if isinstance(commands, str):
        commands = [commands]
    if not commands:
        raise ValueError("at least one command is required")
    if len(commands) > MAX_COMMANDS:
        raise ValueError(f"too many commands (max {MAX_COMMANDS})")
    out: list[str] = []
    stripped_sudo = False
    for raw in commands:
        if not isinstance(raw, str):
            raise ValueError("commands must be strings")
        if "\x00" in raw:
            raise ValueError("commands must not contain NUL bytes")
        line = raw.strip("\n").rstrip()
        if not line.strip():
            continue
        if any(len(part) > MAX_COMMAND_CHARS for part in line.splitlines()):
            raise ValueError(f"command line too long (max {MAX_COMMAND_CHARS} chars)")
        line, n = _SUDO_PREFIX_RE.subn(r"\1", line)
        stripped_sudo = stripped_sudo or n > 0
        out.append(line)
    if not out:
        raise ValueError("at least one non-empty command is required")
    if sum(len(c) for c in out) > MAX_SCRIPT_CHARS:
        raise ValueError("script too large")
    return out, stripped_sudo


# --------------------------------------------------------------------------- #
# Read-path policy (read_config_file)
# --------------------------------------------------------------------------- #


class PathNotAllowed(PermissionError):
    """The requested path is outside the allowlist or on the blocklist."""


# Exact paths and directory prefixes (trailing "/") that are never readable.
# "~" is expanded at check time. This is a deny-list on top of the allowlist.
BUILTIN_BLOCKED_PATHS: tuple[str, ...] = (
    "/etc/shadow", "/etc/shadow-", "/etc/gshadow", "/etc/gshadow-",
    "/etc/security/opasswd", "/etc/sudoers", "/etc/sudoers.d/",
    "/etc/ssl/private/", "/etc/pki/tls/private/", "/etc/letsencrypt/",
    "/etc/NetworkManager/system-connections/", "/etc/wpa_supplicant/",
    "/etc/ipsec.d/private/", "/etc/ipsec.secrets", "/etc/ppp/chap-secrets",
    "/etc/ppp/pap-secrets", "/etc/krb5.keytab", "/etc/libvirt/secrets/",
    "/etc/ssh/ssh_host_*_key", "/etc/openvpn/*.key", "/etc/wireguard/",
    "~/.ssh/", "~/.gnupg/", "~/.password-store/", "~/.pki/", "~/.mozilla/",
    "~/.local/share/keyrings/", "~/.local/share/kwalletd/",
    "~/.config/gh/", "~/.config/hub", "~/.config/gcloud/", "~/.config/rclone/",
    "~/.config/doctl/", "~/.config/op/", "~/.config/Bitwarden/",
    "~/.config/Bitwarden CLI/", "~/.config/1Password/", "~/.config/keepassxc/",
    "~/.config/google-chrome/", "~/.config/chromium/", "~/.config/BraveSoftware/",
    "~/.config/microsoft-edge/", "~/.config/vivaldi/", "~/.config/opera/",
    "~/.config/Code/", "~/.config/VSCodium/", "~/.config/github-copilot/",
    "~/.config/Signal/", "~/.config/discord/", "~/.config/Slack/",
    "~/.config/Element/", "~/.config/goa-1.0/", "~/.config/evolution/",
    "~/.config/session/", "~/.config/kioslaverc", "~/.config/kwalletrc",
    "~/.config/tuxpilot/secrets/", "~/.config/syncthing/", "~/.config/age/",
    "~/.config/sops/", "~/.config/containers/auth.json", "~/.config/helm/",
    "~/.config/sops/age/", "~/.config/remmina/", "~/.config/filezilla/",
)
# Filename patterns (case-insensitive, matched on the basename) never readable.
BLOCKED_NAME_PATTERNS: tuple[str, ...] = (
    ".env", ".env.*", "*.env", "id_*", "*.pem", "*.key", "*.p12", "*.pfx", "*.kdbx",
    "*.keystore", "*.jks", ".netrc", ".pgpass", ".git-credentials", "*credential*",
    "*secret*", "*token*", "*password*", "*.keyring", "keyring*", "auth.json",
    "*.gpg", "*.ovpn", "*.age", ".htpasswd", "shadow", "gshadow", "*.kwl",
)
# When an allowlisted path is a symlink into one of these root-owned system
# directories (e.g. /etc/resolv.conf -> /run/systemd/resolve/stub-resolv.conf),
# the read is permitted as long as the target file is owned by root.
SYSTEM_SYMLINK_TARGET_DIRS: tuple[str, ...] = (
    "/run/systemd/resolve/", "/run/NetworkManager/", "/run/resolvconf/",
    "/usr/lib/", "/usr/share/", "/usr/lib64/", "/lib/",
)


def _expand(p: str) -> str:
    return os.path.expanduser(p)


def _match_blocked(path: str, blocked: Iterable[str]) -> str | None:
    name = os.path.basename(path).lower()
    for pattern in BLOCKED_NAME_PATTERNS:
        if fnmatch.fnmatchcase(name, pattern):
            return f"filename matches blocked pattern {pattern!r}"
    for entry in blocked:
        entry = _expand(entry)
        if any(ch in entry for ch in "*?["):
            if fnmatch.fnmatchcase(path, entry):
                return f"path matches blocked pattern {entry!r}"
        elif entry.endswith("/"):
            if path == entry.rstrip("/") or path.startswith(entry):
                return f"path is inside blocked directory {entry}"
        elif path == entry or path.startswith(entry.rstrip("/") + "/"):
            return f"path is blocked ({entry})"
    return None


def _inside(path: Path, roots: Iterable[str]) -> bool:
    for root in roots:
        root_path = Path(_expand(root))
        try:
            root_resolved = root_path.resolve()
        except OSError:
            continue
        if path == root_resolved or path.is_relative_to(root_resolved):
            return True
    return False


def resolve_read_path(path: str, cfg: Config | None = None) -> Path:
    """Validate a path for read_config_file and return the resolved target.

    Raises PathNotAllowed, FileNotFoundError, IsADirectoryError or ValueError.
    """
    from tuxpilot.config import Config

    cfg = cfg or Config()
    if not isinstance(path, str) or not path.strip():
        raise ValueError("path must be a non-empty string")
    if "\x00" in path:
        raise ValueError("path must not contain NUL bytes")
    expanded = _expand(path.strip())
    if not os.path.isabs(expanded):
        raise PathNotAllowed(f"{path!r}: only absolute paths (or ~/...) are accepted")

    blocked = list(BUILTIN_BLOCKED_PATHS) + list(cfg.extra_blocked_read_paths)

    lexical = os.path.normpath(expanded)
    reason = _match_blocked(lexical, blocked)
    if reason:
        raise PathNotAllowed(f"{path!r} is not readable: {reason}")

    resolved = Path(lexical).resolve(strict=True)  # FileNotFoundError if missing
    reason = _match_blocked(str(resolved), blocked)
    if reason:
        raise PathNotAllowed(f"{path!r} resolves to {resolved}, which is not readable: {reason}")

    if not _inside(resolved, cfg.allowed_read_paths):
        lexical_allowed = _inside(Path(lexical), cfg.allowed_read_paths) or any(
            lexical.startswith(os.path.normpath(_expand(r)) + "/") for r in cfg.allowed_read_paths
        )
        system_target = any(str(resolved).startswith(d) for d in SYSTEM_SYMLINK_TARGET_DIRS)
        try:
            root_owned = resolved.stat().st_uid == 0
        except OSError:
            root_owned = False
        if not (lexical_allowed and system_target and root_owned):
            raise PathNotAllowed(
                f"{path!r} resolves to {resolved}, outside allowed_read_paths "
                f"({', '.join(cfg.allowed_read_paths)})"
            )

    if resolved.is_dir():
        raise IsADirectoryError(f"{resolved} is a directory")
    if not resolved.is_file():
        raise PathNotAllowed(f"{resolved} is not a regular file")
    return resolved


_SECRET_LINE_RE = re.compile(
    r"(?i)^(\s*(?:export\s+)?[\w.\-\[\]]*"
    r"(?:password|passwd|passphrase|secret|token|api[_\-]?key|apikey|private[_\-]?key|psk|"
    r"client[_\-]?secret|access[_\-]?key|auth[_\-]?key|credentials?)"
    r"[\w.\-\[\]]*\s*[=:]\s*)(\S.*)$"
)
_URL_CRED_RE = re.compile(r"(?i)([a-z][a-z0-9+.\-]*://[^/\s:@]+:)([^@\s/]+)(@)")


def redact_secrets(text: str) -> tuple[str, int]:
    """Mask obvious credentials (key = value lines, user:pass@ URLs)."""
    count = 0
    out_lines = []
    for line in text.splitlines(keepends=True):
        body = line.rstrip("\r\n")
        ending = line[len(body):]
        m = _SECRET_LINE_RE.match(body)
        if m and m.group(2).strip() not in ("", '""', "''"):
            body = m.group(1) + "[REDACTED]"
            count += 1
        body, n = _URL_CRED_RE.subn(r"\1[REDACTED]\3", body)
        count += n
        out_lines.append(body + ending)
    return "".join(out_lines), count

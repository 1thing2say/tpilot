# Contributing to TuxPilot

Thanks for helping! TuxPilot lets an AI model propose changes to people's computers, so the bar
for safety is high and the bar for friendliness is too. Small, well-tested PRs are the easiest
to review.

## Development setup

```bash
/usr/bin/python3 -m venv --system-site-packages .venv
```

```bash
.venv/bin/pip install -e ".[dev]"
```

```bash
.venv/bin/pytest -v
```

`--system-site-packages` is required so the distro's PyGObject/GTK4/Libadwaita bindings are
importable (see the README for per-distro packages). The test suite doesn't need a display.

To try the UI without installing the service:

```bash
.venv/bin/tuxpilot-ui
```

```bash
.venv/bin/tuxpilot smoke-test
```

## Ground rules (read before writing code)

1. **Tools are read-only.** Anything that changes the system must go through
   `propose_remediation` and human approval. A PR that adds a mutating tool won't be merged.
2. **Never write to stdout in `tuxpilot-mcp`.** stdout is the MCP JSON-RPC stream. Use
   `logging` (it goes to stderr).
3. **Run external programs only through `tuxpilot.safety.run_command`.** It uses
   `shell=False` and `stdin=/dev/null`, enforces timeouts, never raises for a missing binary,
   and bounds output with `truncated` / `total_lines` metadata.
4. **Validate every argument that comes from the model** before it reaches argv: unit names,
   paths, time expressions, and so on. Reject anything starting with `-` where an option could
   be injected.
5. **Return JSON-serialisable dicts.** Keep them compact: the model pays for every byte.
6. **Safety settings are additive.** Config may add restrictions but never relax the built-in
   blocklists.
7. **Write tests.** Security-relevant changes need tests that show the attack being blocked.

## Adding a built-in tool

Create or extend a module in `src/tuxpilot/tools/`. Every module there is auto-discovered, so no
registration list needs editing.

```python
# src/tuxpilot/tools/hardware.py
from typing import Any

from tuxpilot.registry import tuxpilot_tool
from tuxpilot.safety import run_command
from tuxpilot.tools import current_config


@tuxpilot_tool(category="hardware")
def list_usb_devices() -> dict[str, Any]:
    """List connected USB devices (lsusb). Use for "my webcam/dongle isn't detected"."""
    res = run_command(["lsusb"], cfg=current_config())
    return {"devices": res["stdout"].splitlines(), "truncated": res["truncated"],
            "available": res["available"], "error": res.get("error")}
```

Guidelines:

- The **docstring is the tool description the LLM sees**. Say what the tool inspects and when
  to use it.
- Typed parameters with defaults become the JSON schema automatically. Document them in an
  `Args:` section.
- Handle missing binaries and permission errors as data (e.g. `{"available": false}`), not
  exceptions, unless the input itself is invalid.
- Add the tool name to `BUILTIN_TOOLS` in `tests/test_registry.py`, add unit tests (mock
  `run_command` for deterministic parsing tests), and add a row to the README tools table.

## Adding a distro provider

Providers live in `src/tuxpilot/providers/` and encapsulate distro-specific, **read-only**
package-manager knowledge.

```python
# src/tuxpilot/providers/gentoo.py
from typing import Any

from tuxpilot.providers.base import DistroProvider, register_provider


@register_provider
class GentooProvider(DistroProvider):
    name = "gentoo"
    ids = ("gentoo", "funtoo")           # matched against ID, then ID_LIKE in os-release
    package_manager = "portage"
    lock_files = ("/var/db/.pkg.portage_lockfile",)
    process_names = ("emerge",)

    def package_checks(self) -> list[dict[str, Any]]:
        # Read-only only: no syncs, no installs, no lock acquisition.
        return [self.run(["emerge", "--pretend", "--quiet", "@world"])]

    def problems(self, checks: list[dict[str, Any]]) -> list[str]:
        out = checks[0]
        return ["emerge reports blockers"] if "blocker" in out.get("stdout", "") else []
```

Then:

1. Import it in `src/tuxpilot/providers/__init__.py` so it registers.
2. Add sample `os-release` content and the expected class to `OS_RELEASES` / `EXPECTED` in
   `tests/test_providers.py`. The parametrised `test_provider_checks_are_read_only` checks that
   your checks never run mutating subcommands.
3. Test `problems()` with a `FakeRunner` that returns broken-state output.

Selection rules: an exact `ID` match scores 100; an `ID_LIKE` match scores 50 minus its position.
The `priority` class attribute breaks ties. Unknown distros fall back to `GenericLinuxProvider`.

## Shipping an external plugin package

Community plugins (`tuxpilot-docker`, `tuxpilot-zfs`, `tuxpilot-gpu`, ...) don't need to change
TuxPilot at all.

```toml
[project]
name = "tuxpilot-zfs"
dependencies = ["tuxpilot"]

[project.entry-points."tuxpilot.plugins"]
zfs = "tuxpilot_zfs.plugin:register"     # a callable ...
# or:  zfs = "tuxpilot_zfs.tools"         # ... or a module using @tuxpilot_tool
```

```python
# tuxpilot_zfs/plugin.py
from tuxpilot.safety import run_command
from tuxpilot.tools import current_config


def zpool_status() -> dict:
    """ZFS pool health and errors (zpool status -x)."""
    return run_command(["zpool", "status", "-x"], cfg=current_config())


def register(registry) -> None:
    registry.register(zpool_status, category="zfs")
```

Plugin behaviour to rely on:

- Plugins load after the built-ins. A name clash with an existing tool is an error **for the
  plugin**; it can never replace a built-in.
- If a plugin raises during import or `register`, its partial registrations are rolled back,
  the error appears in `tuxpilot plugins`, and the server keeps running.
- Plugin tools get the same output guardrails as built-ins.
- Plugins may also register providers with `@register_provider`.

## Safety classifier changes

`safety.py` has two jobs. It **blocks** unambiguous catastrophes, and it **rates** everything
else so the human sees an honest badge. When changing it:

- Add the dangerous example to `CATASTROPHIC` (or the risk-level table) in
  `tests/test_safety.py`, and add a nearby **benign** example so you don't introduce false
  positives (e.g. `rm -rf ./build` must not be blocked).
- Prefer the token-based checks in `_classify_segment` over raw regexes. Raw regexes are for
  shapes that tokenising can't capture (fork bombs, `curl | sh`).
- Remember it's defence in depth. Don't promise in docs or the UI that it catches everything.

## Commit and PR checklist

- [ ] `.venv/bin/pytest -v` passes with no warnings (warnings are errors).
- [ ] New behaviour has tests; security fixes include a regression test.
- [ ] Nothing prints to stdout in the MCP server path.
- [ ] README and CONTRIBUTING are updated if user-facing behaviour changed.

## Reporting security issues

Please **don't** open a public issue for a vulnerability (for example a blocklist bypass that
leads to execution without approval, or a socket or Polkit weakness). Use GitHub's private
vulnerability reporting ("Security" tab, then "Report a vulnerability") so it can be fixed
before disclosure.

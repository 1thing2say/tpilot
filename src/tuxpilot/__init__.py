"""TuxPilot: a Linux AI sysadmin assistant with human-in-the-loop approval.

The MCP server (``tuxpilot-mcp``) exposes read-only diagnostics to an LLM and a
``propose_remediation`` tool that never executes anything itself. Proposals are
sent over a private Unix socket to the approval daemon (``tuxpilot-ui``), where a
human inspects, edits, approves or rejects them.
"""

__version__ = "0.1.0"

__all__ = ["__version__"]

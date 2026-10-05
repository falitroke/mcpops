"""mcpops: an MCP server exposing ops tools for agents.

Wraps small, dependency-light Python tools as Model Context Protocol
tools so any MCP client (Claude Desktop, IDE agents, custom loops) can
scan text, files or git history for leaked secrets (:mod:`secretscope`).
"""

__version__ = "0.1.0"

from .server import list_rules, scan_git, scan_paths, scan_text

__all__ = [
    "list_rules",
    "scan_git",
    "scan_paths",
    "scan_text",
    "__version__",
]

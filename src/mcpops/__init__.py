"""mcpops: an MCP server exposing ops tools for agents.

Wraps two small, dependency-light Python tools as Model Context Protocol
tools so any MCP client (Claude Desktop, IDE agents, custom loops) can:

- scan text, files or git history for leaked secrets (:mod:`secretscope`)
- parse server logs and flag anomalies (:mod:`logsentinel`)
"""

__version__ = "0.1.0"

from .server import (
    detect_anomalies,
    list_rules,
    parse_logs,
    scan_git,
    scan_paths,
    scan_text,
)

__all__ = [
    "detect_anomalies",
    "list_rules",
    "parse_logs",
    "scan_git",
    "scan_paths",
    "scan_text",
    "__version__",
]
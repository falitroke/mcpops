"""The MCP server itself.

Every tool is a plain function with a JSON-friendly signature so it can be
unit-tested without speaking MCP. The ``@server.tool`` decorators register
the same functions with the protocol layer.
"""

from __future__ import annotations

import os
from typing import Any, Dict, List, Optional

from mcp.server.mcpserver import MCPServer
from secretscope import BUILTIN_RULES, AllowList, SecretScanner
from secretscope.rules import SEVERITY_ORDER

from . import __version__

server = MCPServer(
    "mcpops",
    version=__version__,
    title="mcpops",
    description="Ops tools for agents: secret scanning (secretscope) and log anomaly detection (logsentinel).",
    instructions=(
        "Use scan_text/scan_paths/scan_git to find leaked secrets in code or "
        "git history."
    ),
)


# ---------------------------------------------------------------------------
# secretscope tools
# ---------------------------------------------------------------------------


def _scan_to_list(findings) -> List[Dict[str, Any]]:
    return [f.to_dict() for f in findings]


def scan_text(text: str) -> Dict[str, Any]:
    """Scan an in-memory text blob for secrets.

    Args:
        text: Any text content (a config file, an env var dump, a snippet).

    Returns:
        ``{"findings": [...], "count": n}`` where each finding has path,
        line, rule_id, description, severity and a redacted preview.
    """
    scanner = SecretScanner()
    findings = _scan_to_list(scanner.scan_text(text, origin="<input>"))
    return {"findings": findings, "count": len(findings)}


def scan_paths(paths: List[str], ignore_rules: Optional[List[str]] = None) -> Dict[str, Any]:
    """Scan files or directories on disk for secrets.

    Args:
        paths: Files or directories to walk (common skip dirs are excluded).
        ignore_rules: Rule ids to silence, e.g. ``["generic-api-key"]``.

    Returns:
        ``{"findings": [...], "count": n, "files_scanned": n}``.
    """
    allow = AllowList(rules=frozenset(ignore_rules or ()))
    scanner = SecretScanner(allow_list=allow)
    findings = _scan_to_list(scanner.scan_paths(paths))
    return {"findings": findings, "count": len(findings), "files_scanned": scanner.files_scanned}


def scan_git(path: str = ".", history_depth: Optional[int] = None) -> Dict[str, Any]:
    """Scan a git repository (working tree + history) for secrets.

    Args:
        path: Repository directory. Defaults to the server's cwd.
        history_depth: Optional cap on how many commits to inspect.

    Returns:
        ``{"findings": [...], "count": n}``.
    """
    scanner = SecretScanner()
    previous = os.getcwd()
    os.chdir(path)
    try:
        findings = _scan_to_list(scanner.scan_git(history_depth=history_depth))
    finally:
        os.chdir(previous)
    return {"findings": findings, "count": len(findings)}


def list_rules() -> Dict[str, Any]:
    """List every built-in detection rule with severity and description.

    Returns:
        ``{"rules": [{"rule_id", "description", "severity"}, ...]}``.
    """
    rules = [
        {
            "rule_id": r.rule_id,
            "description": r.description,
            "severity": r.severity,
        }
        for r in sorted(BUILTIN_RULES, key=lambda r: (-SEVERITY_ORDER[r.severity], r.rule_id))
    ]
    return {"rules": rules, "count": len(rules)}


# ---------------------------------------------------------------------------
# registration
# ---------------------------------------------------------------------------

for _fn in (scan_text, scan_paths, scan_git, list_rules):
    server.tool()(_fn)


def main() -> None:
    """Console entry point: serve over stdio (the default MCP transport)."""
    server.run(transport="stdio")


if __name__ == "__main__":
    main()

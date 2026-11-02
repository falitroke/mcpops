"""The MCP server itself.

Every tool is a plain function with a JSON-friendly signature so it can be
unit-tested without speaking MCP. The ``@server.tool`` decorators register
the same functions with the protocol layer.
"""

from __future__ import annotations

import os
from typing import Any, Dict, List, Optional

from logsentinel import AnomalyDetector, parse_line
from logsentinel.parser import PARSERS
from mcp.server.mcpserver import MCPServer
from secretscope import BUILTIN_RULES, AllowList, SecretScanner
from secretscope.rules import SEVERITY_ORDER

from . import __version__

#: Hard cap on how many log lines a single call may process.
MAX_LOG_LINES = 5000

server = MCPServer(
    "mcpops",
    version=__version__,
    title="mcpops",
    description="Ops tools for agents: secret scanning (secretscope) and log anomaly detection (logsentinel).",
    instructions=(
        "Use scan_text/scan_paths/scan_git to find leaked secrets in code or "
        "git history. Use parse_logs to structure raw log lines and "
        "detect_anomalies to flag unusual ones against the traffic in the "
        "same batch."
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
# logsentinel tools
# ---------------------------------------------------------------------------


def _parse(lines: List[str], parser: str):
    if parser not in PARSERS:
        raise ValueError(f"unknown parser {parser!r} (known: {sorted(PARSERS)})")
    trimmed = lines[:MAX_LOG_LINES]
    return trimmed, [parse_line(line, parser) for line in trimmed]


def parse_logs(lines: List[str], parser: str = "generic-iso") -> Dict[str, Any]:
    """Parse raw log lines into structured records.

    Args:
        lines: Raw log lines, one per entry (max 5000).
        parser: One of ``generic-iso``, ``apache-common`` or
            ``syslog-rfc5424-ish``.

    Returns:
        ``{"records": [{timestamp, level, message, fields}, ...], "count": n}``.
    """
    kept, parsed = _parse(lines, parser)
    records = [
        {
            "timestamp": ll.timestamp.isoformat() if ll.timestamp else None,
            "level": ll.level,
            "message": ll.message,
            "fields": ll.fields,
        }
        for ll in parsed
    ]
    return {"records": records, "count": len(records), "truncated": len(lines) - len(kept)}


def detect_anomalies(
    lines: List[str],
    parser: str = "generic-iso",
    threshold: float = 0.6,
) -> Dict[str, Any]:
    """Fit an isolation forest on the batch and return its anomalous lines.

    Args:
        lines: Raw log lines, one per entry (max 5000).
        parser: Log format, see :func:`parse_logs`.
        threshold: Score in (0, 1] above which a line counts as anomalous.

    Returns:
        ``{"anomalies": [{message, level, score}, ...], "count": n,
        "scored": n, "truncated": n}``.
    """
    kept, parsed = _parse(lines, parser)
    detector = AnomalyDetector(seed=17)
    detector.fit(parsed)
    scored = detector.score(parsed)
    anomalies = [
        {"message": s.message, "level": s.level, "score": round(s.score, 4)}
        for s in scored
        if s.score >= threshold
    ]
    return {
        "anomalies": anomalies,
        "count": len(anomalies),
        "scored": len(scored),
        "truncated": len(lines) - len(kept),
    }


# ---------------------------------------------------------------------------
# registration
# ---------------------------------------------------------------------------

for _fn in (scan_text, scan_paths, scan_git, list_rules, parse_logs, detect_anomalies):
    server.tool()(_fn)


def main() -> None:
    """Console entry point: serve over stdio (the default MCP transport)."""
    server.run(transport="stdio")


if __name__ == "__main__":
    main()
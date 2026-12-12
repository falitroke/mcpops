# mcpops

[![CI](https://github.com/falitroke/mcpops/actions/workflows/ci.yml/badge.svg)](https://github.com/falitroke/mcpops/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/mcpops)](https://pypi.org/project/mcpops/)
[![Downloads](https://img.shields.io/pypi/dm/mcpops)](https://pypi.org/project/mcpops/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

An MCP (Model Context Protocol) server that exposes operational tools to AI
agents: leak **secret scanning** and **log anomaly detection**.

It wraps two small, pure-stdlib Python packages:

- [secretscope](https://github.com/falitroke/secretscope) — regex + entropy
  secret scanning over text, files and git history.
- [logsentinel](https://github.com/falitroke/logsentinel) — unsupervised
  anomaly detection (isolation forest) over server logs.

## Why this exists

Agents that operate infrastructure need two reflexes: *did someone commit a
credential?* and *is this log line normal?* Both answers already existed as
tiny CLI tools; mcpops exposes them as MCP tools so any client — Claude
Desktop, an IDE agent, or your own loop — can call them directly.

## Installation

```bash
pip install mcpops
```

Requires Python 3.10+ and the [`mcp`](https://pypi.org/project/mcp/) SDK.

## Tools

| Tool | Wraps | What it does |
|---|---|---|
| `scan_text` | `secretscope.scan_text` | Scan an in-memory blob for secrets |
| `scan_paths` | `secretscope.scan_paths` | Scan files/directories on disk |
| `scan_git` | `secretscope.scan_git` | Scan a git repo working tree + history |
| `list_rules` | `secretscope.BUILTIN_RULES` | List every detection rule |
| `parse_logs` | `logsentinel.parse_line` | Parse raw log lines into structured records |
| `detect_anomalies` | `logsentinel.AnomalyDetector` | Fit an isolation forest on a batch and flag odd lines |

All tools return JSON-friendly dicts. Secret values are never returned in
full — only a redacted preview (first/last 4 chars).

## Run it

```bash
mcpops            # serves over stdio, the default MCP transport
python -m mcpops  # same thing
```

Register it with an MCP client, e.g. in Claude Desktop's `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "mcpops": {
      "command": "mcpops"
    }
  }
}
```

## Example calls

Scan a string:

```json
{"name": "scan_text", "arguments": {"text": "aws_key = \"AKIAIOSFODNN7EXAMPLE\""}}
```

```json
{"findings": [{"path": "<input>", "line": 1, "rule_id": "aws-access-key",
  "description": "AWS access key id", "severity": "high",
  "secret_preview": "AKIA******MPLE (20 chars)"}], "count": 1}
```

Flag anomalous log lines:

```json
{"name": "detect_anomalies", "arguments": {"lines": ["2026-12-01T10:00:00 INFO request completed status=200", "..."]}}
```

## Development

```bash
git clone https://github.com/falitroke/mcpops
cd mcpops
python -m venv .venv && .venv\Scripts\activate   # or: source .venv/bin/activate
pip install -e ".[dev]"
pytest -q
```

## About

Built and maintained solo by [Rafael Fuentes](https://github.com/falitroke) —
part of a small family of infrastructure tools (secretscope, logsentinel,
ragkit, zipbench, promptbench).

## License

MIT — see [LICENSE](LICENSE).
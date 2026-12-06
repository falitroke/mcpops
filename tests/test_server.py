"""Unit tests for the plain tool functions (no MCP transport needed)."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from mcpops import server


# ---------------------------------------------------------------------------
# secretscope tools
# ---------------------------------------------------------------------------


def test_scan_text_finds_aws_key():
    result = server.scan_text('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n')
    assert result["count"] == 1
    finding = result["findings"][0]
    assert finding["severity"] in ("high", "critical")
    assert "AKIA" in finding["secret_preview"]


def test_scan_text_clean_input():
    result = server.scan_text("nothing interesting here\n")
    assert result == {"findings": [], "count": 0}


def test_scan_text_json_serializable():
    result = server.scan_text('token = "ghp_' + "a" * 36 + '"')
    json.dumps(result)  # must not raise


def test_scan_paths(tmp_path):
    target = tmp_path / "config.py"
    target.write_text('api_key = "sk-' + "x" * 32 + '"\n', encoding="utf-8")
    clean = tmp_path / "notes.txt"
    clean.write_text("just notes\n", encoding="utf-8")
    result = server.scan_paths([str(tmp_path)])
    assert result["count"] >= 1
    assert result["files_scanned"] >= 2


def test_scan_paths_ignore_rules(tmp_path):
    target = tmp_path / "config.py"
    target.write_text('api_key = "sk-' + "x" * 32 + '"\n', encoding="utf-8")
    noisy = server.scan_paths([str(tmp_path)])
    quiet = server.scan_paths([str(tmp_path)], ignore_rules=[f["rule_id"] for f in noisy["findings"]])
    assert quiet["count"] == 0


def test_scan_paths_missing_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        server.scan_paths([str(tmp_path / "nope")])


def test_scan_git(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()

    def git(*args):
        subprocess.run(
            ["git", *args], cwd=repo, check=True, capture_output=True
        )

    git("init", "-q")
    git("config", "user.email", "t@example.com")
    git("config", "user.name", "t")
    (repo / "deploy.sh").write_text('export SECRET="ghp_' + "b" * 36 + '"\n', encoding="utf-8")
    git("add", ".")
    git("commit", "-qm", "add deploy script")
    result = server.scan_git(path=str(repo))
    assert result["count"] >= 1
    assert any("ghp_" in f["secret_preview"] or "ghp" in f["rule_id"] for f in result["findings"])


def test_list_rules():
    result = server.list_rules()
    assert result["count"] >= 5
    ids = [r["rule_id"] for r in result["rules"]]
    assert len(ids) == len(set(ids))
    severities = {"critical", "high", "medium", "low"}
    assert all(r["severity"] in severities for r in result["rules"])


# ---------------------------------------------------------------------------
# logsentinel tools
# ---------------------------------------------------------------------------

NORMAL_LINES = [
    "2026-12-01T10:00:0{i} INFO request completed path=/api/users status=200 duration={i}ms",
    "2026-12-01T10:00:1{i} INFO request completed path=/api/orders status=200 duration={i}ms",
]


def _normal_batch(n=40):
    return [
        line.format(i=i % 10)
        for i in range(n)
        for line in NORMAL_LINES
    ]


def test_parse_logs_generic():
    result = server.parse_logs(["2026-12-01T10:00:00 INFO server started"])
    assert result["count"] == 1
    record = result["records"][0]
    assert record["level"] == "INFO"
    assert record["timestamp"].startswith("2026-12-01")


def test_parse_logs_bad_parser():
    with pytest.raises(ValueError):
        server.parse_logs(["x"], parser="nope")


def test_parse_logs_truncation():
    result = server.parse_logs(["l"] * (server.MAX_LOG_LINES + 50))
    assert result["count"] == server.MAX_LOG_LINES
    assert result["truncated"] == 50


def test_detect_anomalies_flags_weird_line():
    batch = _normal_batch()
    batch.append("2026-12-01T11:00:00 FATAL kernel panic 0xdeadbeef 0x12345678 0xabcdef01 near-symmetric-isolation")
    result = server.detect_anomalies(batch)
    assert result["scored"] == len(batch)
    assert result["count"] >= 1
    assert result["anomalies"][0]["score"] >= 0.6
    json.dumps(result)  # must not raise


def test_detect_anomalies_custom_threshold():
    result = server.detect_anomalies(_normal_batch(10), threshold=0.99)
    assert result["count"] == 0


def test_detect_anomalies_bad_parser():
    with pytest.raises(ValueError):
        server.detect_anomalies(["x"], parser="nope")


# ---------------------------------------------------------------------------
# registration
# ---------------------------------------------------------------------------


def test_tools_registered():
    import asyncio

    tools = asyncio.run(server.server.list_tools())
    names = {t.name for t in tools}
    assert names == {
        "scan_text",
        "scan_paths",
        "scan_git",
        "list_rules",
        "parse_logs",
        "detect_anomalies",
    }


def test_version():
    from mcpops import __version__

    assert __version__ == "0.1.0"
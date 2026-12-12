# Changelog

All notable changes to this project are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/).

## [0.1.0] - 2026-12-13

### Added

- Initial release: MCP server exposing six tools.
  - `scan_text`, `scan_paths`, `scan_git`, `list_rules` (wrapping secretscope).
  - `parse_logs`, `detect_anomalies` (wrapping logsentinel).
- stdio transport via the `mcpops` console script and `python -m mcpops`.
- Unit test suite covering every tool function.
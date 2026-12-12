# Contributing

Thanks for your interest in improving mcpops!

## Development setup

```bash
git clone https://github.com/falitroke/mcpops
cd mcpops
python -m venv .venv
.venv\Scripts\activate        # Windows (or: source .venv/bin/activate)
pip install -e ".[dev]"
pytest -q
```

All tests must pass before opening a pull request. The tool functions in
`src/mcpops/server.py` are plain functions — test them directly, no MCP
transport required.

## Pull requests

1. Fork the repo and create a branch from `main`.
2. Keep changes focused; one feature or fix per PR.
3. Add or update tests for any behavior change.
4. Describe what and why in the PR description.

## Reporting issues

Open a [GitHub issue](https://github.com/falitroke/mcpops/issues) with:

- what you expected and what happened,
- your Python version and `pip show mcpops mcp secretscope falit-logsentinel`,
- a minimal reproduction if possible.

## License

By contributing you agree that your contributions will be licensed under the
[MIT License](LICENSE).
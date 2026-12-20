# Contributing to BroDefender

Contributions are welcome! Please follow the project invariants before opening a pull request:

1. **Strictly read-only:** no rule or collector command may modify files, install packages, or execute untrusted code on inspected servers or workspaces.
2. **False-positive tests are mandatory:** every new rule or feed matcher must include both a positive fixture and a clean (negative) fixture proving zero false positives.
3. **Public hygiene:** `tests/test_public_hygiene.py` and `tests/test_source_hygiene.py` must pass (no private domains, legacy names, or control characters in regexes).
4. **Lint & test suite:**
   ```bash
   uv run ruff check .
   uv run pytest -m "not ssh and not live"
   ```

# Security Policy

## Read-Only Contract

BroDefender is designed to be strictly read-only on inspected targets:
- It never executes target application code (`wp-cli`, `artisan`, `manage.py`, git hooks, etc.).
- It never sends exploit payloads, fuzzing traffic, or credential brute-force requests.
- Passwords and API tokens are read strictly from the OS credential store (`keyring`) and are never requested via chat or MCP elicitation forms.
- Every report file and MCP response is passed through a fail-closed secret masker (`Masker.assert_clean`).

## Reporting a Vulnerability

If you discover a security issue in BroDefender (such as secret-masking bypass, unsafe shell quoting, or unintended write/execution on a target):
1. Do **not** open a public issue with exploit details.
2. Use GitHub Security Advisories (Private Vulnerability Reporting) on the repository, or contact the maintainers directly.
3. Include reproduction steps and affected BroDefender version. We aim to acknowledge reports within 48 hours.

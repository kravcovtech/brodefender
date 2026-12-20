# BroDefender Security Audit Rules

- When invoking `brodefender` MCP tools (`audit`, `audit_diff`, `accept_risk`, `targets`), always pass `project_path` pointing to the active workspace folder.
- Never ask the user to paste SSH passwords or API tokens in chat — instruct them to store credentials in the OS keyring via `brodefender set-password <target>`.
- Present any detected signs of compromise (IOC) first as an incident before P0/P1/P2 remediation tasks, and always surface unchecked items from the Coverage section.

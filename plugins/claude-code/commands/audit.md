---
description: Run a full read-only BroDefender security audit of the current project, server and website
---

Call the `brodefender` MCP tool `audit` with `project_path` set to the current workspace folder and `scope: "all"` (or the scope requested by the user). Follow the `brodefender` skill rules: present IOC incidents first, then P0/P1/P2 findings, then unchecked Coverage items. Never ask for passwords in chat.

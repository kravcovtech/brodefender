"""Signs of compromise (stage 7): IOC and SRV-08. Importing this package registers the rules."""

from brodefender.rules.ioc import files, host  # noqa: F401 — importing registers the rules

"""Regenerate docs/findings.schema.json from the model: ``python -m brodefender.schema_dump``."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from brodefender.models import json_schema


def main() -> None:
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("docs/findings.schema.json")
    text = json.dumps(json_schema(), ensure_ascii=False, indent=2) + "\n"
    out.write_text(text, encoding="utf-8", newline="\n")
    print(f"written {out}")


if __name__ == "__main__":
    main()

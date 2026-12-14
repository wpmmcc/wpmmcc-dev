#!/usr/bin/env python3
"""Mock verify checklist for official Skills catalog (no real Agent session)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "registry" / "official-skills.json"
REQUIRED = ("when_to_use", "mcp_tools", "verify_checklist")


def main() -> int:
    raw = json.loads(CATALOG.read_text(encoding="utf-8"))
    skills = raw.get("skills") or []
    if not skills:
        print("FAIL: empty skills catalog", file=sys.stderr)
        return 1
    errors: list[str] = []
    for sk in skills:
        sid = sk.get("id", "?")
        for key in REQUIRED:
            val = sk.get(key)
            if key == "when_to_use":
                if not isinstance(val, str) or not val.strip():
                    errors.append(f"{sid}: missing {key}")
            else:
                if not isinstance(val, list) or not val:
                    errors.append(f"{sid}: missing non-empty {key}")
        for tool in sk.get("mcp_tools") or []:
            if not isinstance(tool, str) or not tool.strip():
                errors.append(f"{sid}: bad mcp tool entry")
    if errors:
        print("FAIL official skills quality:")
        for e in errors:
            print(f"  - {e}")
        return 1
    print(
        f"OK official skills quality: {len(skills)} skills "
        "with when_to_use/mcp_tools/verify_checklist"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

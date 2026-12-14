#!/usr/bin/env python3
"""Fill apps/web-portal/public/releases/manifest.json from a signed artifact directory (G3).

Usage:
  python3 scripts/fill-releases-manifest.py \\
    --artifacts-dir /path/to/signed/packages \\
    --version 0.1.0 \\
    --publisher wpmmcc-dev \\
    [--write]

Without --write, prints the would-be manifest JSON to stdout.
Looks for filenames matching wpmmcc-dev_<target>.(exe|dmg|deb) and computes SHA-256.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

TARGETS = [
    ("win-x64", "wpmmcc-dev_win-x64.exe", "Windows x64 (NSIS)"),
    ("win-arm64", "wpmmcc-dev_win-arm64.exe", "Windows ARM64 (NSIS)"),
    ("darwin-x64", "wpmmcc-dev_darwin-x64.dmg", "macOS Intel (DMG)"),
    ("darwin-arm64", "wpmmcc-dev_darwin-arm64.dmg", "macOS Apple Silicon (DMG)"),
    ("linux-x64", "wpmmcc-dev_linux-x64.deb", "Linux x64 (.deb)"),
    ("linux-arm64", "wpmmcc-dev_linux-arm64.deb", "Linux ARM64 (.deb)"),
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def human_size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            if unit == "B":
                return f"{n} B"
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--artifacts-dir", required=True, type=Path)
    ap.add_argument("--version", required=True)
    ap.add_argument("--publisher", default="wpmmcc-dev")
    ap.add_argument(
        "--write",
        action="store_true",
        help="Write to apps/web-portal/public/releases/manifest.json",
    )
    ap.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional explicit output path (implies write)",
    )
    args = ap.parse_args()
    root = Path(__file__).resolve().parents[1]
    artifacts_dir: Path = args.artifacts_dir
    if not artifacts_dir.is_dir():
        print(f"error: artifacts dir not found: {artifacts_dir}", file=sys.stderr)
        return 1

    rows = []
    missing = []
    for tid, filename, label in TARGETS:
        path = artifacts_dir / filename
        if not path.is_file():
            missing.append(filename)
            rows.append(
                {
                    "id": tid,
                    "label": label,
                    "filename": filename,
                    "sha256": "",
                    "sizeLabel": "—",
                    "available": False,
                }
            )
            continue
        digest = sha256_file(path)
        size = path.stat().st_size
        rows.append(
            {
                "id": tid,
                "label": label,
                "filename": filename,
                "sha256": digest,
                "sizeLabel": human_size(size),
                "available": True,
            }
        )

    body = {
        "version": args.version,
        "publisher": args.publisher,
        "artifacts": rows,
    }
    text = json.dumps(body, indent=2, ensure_ascii=False) + "\n"
    out_path = args.out
    if args.write or out_path is not None:
        dest = out_path or (root / "apps/web-portal/public/releases/manifest.json")
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
        print(f"wrote {dest}", file=sys.stderr)
        if missing:
            print(f"warning: missing artifacts: {', '.join(missing)}", file=sys.stderr)
    else:
        sys.stdout.write(text)
        if missing:
            print(f"warning: missing artifacts: {', '.join(missing)}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

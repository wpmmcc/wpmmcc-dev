#!/usr/bin/env python3
"""Stage CLI & MCP sidecar binaries into apps/desktop/src-tauri/binaries/ for Tauri bundle."""

from __future__ import annotations

import argparse
import os
import pathlib
import shutil
import sys


def stage_sidecars(target: str, profile: str = "release", root: pathlib.Path | None = None) -> list[pathlib.Path]:
    repo_root = root or pathlib.Path(__file__).resolve().parent.parent
    exe_ext = ".exe" if "windows" in target else ""
    src_dir = repo_root / "target" / target / profile
    if not src_dir.is_dir():
        src_dir = repo_root / "target" / profile

    dest_dir = repo_root / "apps" / "desktop" / "src-tauri" / "binaries"
    dest_dir.mkdir(parents=True, exist_ok=True)

    staged: list[pathlib.Path] = []
    for base in ("wpmmcc-dev", "wpmmcc-dev-mcp"):
        src = src_dir / f"{base}{exe_ext}"
        if not src.is_file():
            raise FileNotFoundError(f"Missing built sidecar binary: {src}")
        dst = dest_dir / f"{base}-{target}{exe_ext}"
        shutil.copy2(src, dst)
        if not exe_ext:
            os.chmod(dst, 0o755)
        staged.append(dst)
    return staged


def main() -> int:
    parser = argparse.ArgumentParser(description="Stage wpmmcc-dev CLI & MCP Tauri sidecars.")
    parser.add_argument("--target", required=True, help="Rust target triple, e.g. x86_64-pc-windows-msvc")
    parser.add_argument("--profile", default="release", help="Cargo build profile (default: release)")
    parser.add_argument("--dry-run", action="store_true", help="Print resolved sidecar paths without copying")
    args = parser.parse_args()

    if args.dry_run:
        exe_ext = ".exe" if "windows" in args.target else ""
        print(f"DRY_RUN target={args.target} profile={args.profile}")
        for base in ("wpmmcc-dev", "wpmmcc-dev-mcp"):
            print(f"  -> apps/desktop/src-tauri/binaries/{base}-{args.target}{exe_ext}")
        return 0

    staged = stage_sidecars(args.target, args.profile)
    for p in staged:
        print(f"STAGED_SIDECAR={p}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

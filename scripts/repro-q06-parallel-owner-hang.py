#!/usr/bin/env python3
"""Q06: reproduce / detect parallel Owner hang across two isolated Profiles.

Historical lab note: running official-templates batch2 and beginner e2e in parallel
on one Mac left a stuck `__owner`. This script does NOT run those full suites.
It starts two short Owner-bound CLI workloads under separate HOME/Profile trees
with a hard timeout and reports whether either process hung past the deadline.

Usage:
  python3 scripts/repro-q06-parallel-owner-hang.py [--bin-dir DIR] [--timeout-sec 90]

Exit codes:
  0 = both sides finished before timeout (no hang in this light repro)
  2 = at least one side timed out / hung (repro positive)
  1 = setup / invocation error
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def find_cli(bin_dir: Path | None) -> Path:
    candidates = []
    if bin_dir:
        candidates.append(bin_dir / "wpmmcc-dev")
        candidates.append(bin_dir / "wpmmcc-app-cli")
    candidates.extend(
        [
            ROOT / "target" / "release" / "wpmmcc-app-cli",
            ROOT / "target" / "debug" / "wpmmcc-app-cli",
            ROOT / "release" / "bin" / "wpmmcc-app-cli",
        ]
    )
    for c in candidates:
        if c.is_file() and os.access(c, os.X_OK):
            return c
    raise SystemExit("wpmmcc-app-cli not found; build or pass --bin-dir")


def fixture_env(home: Path, profile: str) -> dict[str, str]:
    env = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR", "PATHEXT") if k in os.environ}
    env.update(
        HOME=str(home),
        USERPROFILE=str(home),
        WPMMCC_PROFILE=profile,
        WPMMCC_SECRET_BACKEND="file",
        NO_PROXY="127.0.0.1,localhost",
        no_proxy="127.0.0.1,localhost",
    )
    for suffix, directory in (("CONFIG", ".config"), ("DATA", ".local/share"), ("CACHE", ".cache")):
        env[f"XDG_{suffix}_HOME"] = str(home / directory)
    return env


def run_side(cli: Path, home: Path, profile: str, project: Path, label: str) -> subprocess.Popen:
    env = fixture_env(home, profile)
    project.mkdir(parents=True, exist_ok=True)
    # Lightweight Owner traffic: init + brief + port allocation via project open path.
    # Concurrent Owner traffic under two Profiles: init then brief.
    script = home / f"q06-{label}.sh"
    script.write_text(
        "#!/bin/sh\n"
        "set -e\n"
        f'CLI="{cli}"\n'
        f'PROJ="{project}"\n'
        f'NAME="Q06 {label}"\n'
        f'PROF="{profile}"\n'
        '"$CLI" --profile "$PROF" init --dir "$PROJ" --name "$NAME" --project-type script\n'
        '"$CLI" --profile "$PROF" --project-dir "$PROJ" brief\n'
        '"$CLI" --profile "$PROF" --project-dir "$PROJ" env status\n',
        encoding="utf-8",
    )
    script.chmod(0o755)
    return subprocess.Popen(
        ["/bin/sh", str(script)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=None)
    parser.add_argument("--timeout-sec", type=int, default=90)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args()

    cli = find_cli(args.bin_dir)
    root = Path(tempfile.mkdtemp(prefix="wpmmcc-q06-"))
    home_a = root / "home-a"
    home_b = root / "home-b"
    home_a.mkdir()
    home_b.mkdir()

    started = time.time()
    proc_a = run_side(cli, home_a, "q06-a", root / "proj-a", "A")
    proc_b = run_side(cli, home_b, "q06-b", root / "proj-b", "B")

    timed_out = []
    outputs = {}
    for label, proc in (("A", proc_a), ("B", proc_b)):
        try:
            out, _ = proc.communicate(timeout=args.timeout_sec)
            outputs[label] = {"rc": proc.returncode, "out": (out or "")[-4000:]}
        except subprocess.TimeoutExpired:
            timed_out.append(label)
            proc.send_signal(signal.SIGTERM)
            try:
                out, _ = proc.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                out, _ = proc.communicate()
            outputs[label] = {"rc": None, "out": (out or "")[-4000:], "timed_out": True}

    # Best-effort Owner cleanup under fixture homes only.
    for home in (home_a, home_b):
        for daemon in home.glob(".wpmmcc-dev-*/daemon.json"):
            try:
                info = json.loads(daemon.read_text(encoding="utf-8"))
                host, _, port = info.get("listen_addr", "").rpartition(":")
                if host == "127.0.0.1" and port.isdigit():
                    subprocess.run(
                        ["curl", "-sS", "-m", "2", "-X", "POST", f"http://127.0.0.1:{port}/v1/shutdown"],
                        check=False,
                        capture_output=True,
                    )
            except Exception:
                pass

    report = {
        "suite": "q06-parallel-owner-hang",
        "cli": str(cli),
        "timeout_sec": args.timeout_sec,
        "elapsed_sec": round(time.time() - started, 2),
        "timed_out": timed_out,
        "outputs": outputs,
        "fixture_root": str(root),
        "limits": [
            "Light repro (project init x2); does not substitute full batch2∥beginner",
            "Positive hang still requires heavier workloads if this run exits 0",
        ],
    }
    text = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
    print(text)
    if timed_out:
        print(f"Q06 REPRO POSITIVE: timed out sides={timed_out}", file=sys.stderr)
        return 2
    print("Q06 light repro: both sides finished (no hang at this intensity)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Q08 · emit JSON/Markdown test-count summaries from cargo/CI artifacts.

Parses:
  - cargo test / cargo nextest human summaries (`test result: ok. N passed; …`)
  - nextest JSON lines (`type":"suite"` / `"type":"test"`) when present
  - junit-like XML (`<testsuite … tests="N" failures="M" …>`)
  - prior summary JSON (pass-through / merge)

Default outputs (when --out-dir is used):
  docs/panorama/generated/test-matrix-summary.json
  docs/panorama/generated/test-matrix-summary.md

Docs (docs/panorama/11-test-matrix.md) link these when present; hand-copied
baselines remain historical only.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUT_DIR = ROOT / "docs" / "panorama" / "generated"

# cargo: test result: ok. 568 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
_RE_CARGO_RESULT = re.compile(
    r"test result:\s*(?P<status>\w+)\.\s*"
    r"(?P<passed>\d+)\s+passed;\s*"
    r"(?P<failed>\d+)\s+failed;\s*"
    r"(?P<ignored>\d+)\s+ignored",
    re.IGNORECASE,
)
# pnpm / node:test style: # tests 63 / # pass 63 / # fail 0
_RE_NODE_TESTS = re.compile(r"^#\s+tests\s+(\d+)\s*$", re.MULTILINE)
_RE_NODE_PASS = re.compile(r"^#\s+pass\s+(\d+)\s*$", re.MULTILINE)
_RE_NODE_FAIL = re.compile(r"^#\s+fail\s+(\d+)\s*$", re.MULTILINE)
# go-nogo / custom: 10/10 static gates PASS
_RE_FRAC = re.compile(
    r"(?P<passed>\d+)\s*/\s*(?P<total>\d+)\s+(?:static\s+)?(?:gates?|checks?|passed)",
    re.IGNORECASE,
)


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def empty_counts() -> dict[str, int]:
    return {
        "passed": 0,
        "failed": 0,
        "ignored": 0,
        "suites": 0,
        "total": 0,
    }


def merge_counts(dst: dict[str, int], src: dict[str, int]) -> None:
    for key in ("passed", "failed", "ignored", "suites", "total"):
        dst[key] = int(dst.get(key, 0)) + int(src.get(key, 0))


def parse_cargo_text(text: str) -> dict[str, int]:
    counts = empty_counts()
    for m in _RE_CARGO_RESULT.finditer(text):
        passed = int(m.group("passed"))
        failed = int(m.group("failed"))
        ignored = int(m.group("ignored"))
        counts["passed"] += passed
        counts["failed"] += failed
        counts["ignored"] += ignored
        counts["suites"] += 1
        counts["total"] += passed + failed + ignored
    return counts


def parse_node_tap(text: str) -> dict[str, int]:
    counts = empty_counts()
    tests_m = _RE_NODE_TESTS.search(text)
    pass_m = _RE_NODE_PASS.search(text)
    fail_m = _RE_NODE_FAIL.search(text)
    if not tests_m and not pass_m:
        return counts
    passed = int(pass_m.group(1)) if pass_m else 0
    failed = int(fail_m.group(1)) if fail_m else 0
    total = int(tests_m.group(1)) if tests_m else passed + failed
    counts["passed"] = passed
    counts["failed"] = failed
    counts["total"] = total
    counts["suites"] = 1
    return counts


def parse_frac_lines(text: str) -> dict[str, int]:
    counts = empty_counts()
    for m in _RE_FRAC.finditer(text):
        passed = int(m.group("passed"))
        total = int(m.group("total"))
        counts["passed"] += passed
        counts["failed"] += max(0, total - passed)
        counts["total"] += total
        counts["suites"] += 1
    return counts


def parse_nextest_jsonl(text: str) -> dict[str, int]:
    counts = empty_counts()
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        kind = obj.get("type") or obj.get("event")
        if kind == "suite" and isinstance(obj.get("summary"), dict):
            summary = obj["summary"]
            counts["passed"] += int(summary.get("passed", 0))
            counts["failed"] += int(summary.get("failed", 0))
            counts["ignored"] += int(summary.get("ignored", 0) or summary.get("skipped", 0))
            counts["suites"] += 1
        elif kind in {"test", "case"} and obj.get("result") in {"pass", "passed", "ok", "fail", "failed"}:
            if obj["result"] in {"pass", "passed", "ok"}:
                counts["passed"] += 1
            else:
                counts["failed"] += 1
            counts["total"] += 1
    if counts["suites"] and counts["total"] == 0:
        counts["total"] = counts["passed"] + counts["failed"] + counts["ignored"]
    return counts


def parse_junit_xml(text: str) -> dict[str, int]:
    counts = empty_counts()
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return counts
    suites = [root] if root.tag.endswith("testsuite") else list(root.iter())
    for el in suites:
        if not el.tag.endswith("testsuite"):
            continue
        tests = int(el.attrib.get("tests", 0) or 0)
        failures = int(el.attrib.get("failures", 0) or 0)
        errors = int(el.attrib.get("errors", 0) or 0)
        skipped = int(el.attrib.get("skipped", 0) or 0)
        failed = failures + errors
        passed = max(0, tests - failed - skipped)
        counts["passed"] += passed
        counts["failed"] += failed
        counts["ignored"] += skipped
        counts["total"] += tests
        counts["suites"] += 1
    return counts


def parse_summary_json(text: str) -> dict[str, int]:
    data = json.loads(text)
    if isinstance(data.get("counts"), dict):
        src = data["counts"]
    elif isinstance(data, dict):
        src = data
    else:
        return empty_counts()
    counts = empty_counts()
    for key in counts:
        if key in src:
            counts[key] = int(src[key])
    if counts["total"] == 0:
        counts["total"] = counts["passed"] + counts["failed"] + counts["ignored"]
    if counts["suites"] == 0 and counts["total"]:
        counts["suites"] = 1
    return counts


def detect_and_parse(text: str, *, hint: str | None = None) -> dict[str, int]:
    hint = (hint or "").lower()
    # Explicit single-format hints stay exclusive.
    if hint in {"json", "summary"}:
        try:
            return parse_summary_json(text)
        except json.JSONDecodeError:
            return empty_counts()
    if hint in {"junit", "xml"}:
        return parse_junit_xml(text)
    if hint in {"nextest", "jsonl"}:
        return parse_nextest_jsonl(text)
    if hint in {"cargo", "txt"}:
        return parse_cargo_text(text)
    if hint in {"node", "tap"}:
        return parse_node_tap(text)

    # Auto: merge all recognizable patterns in one artifact (cargo + node + gates).
    if text.lstrip().startswith("{") and "\n{" not in text.lstrip():
        try:
            return parse_summary_json(text)
        except json.JSONDecodeError:
            pass
    merged = empty_counts()
    for part in (
        parse_junit_xml(text),
        parse_nextest_jsonl(text),
        parse_cargo_text(text),
        parse_node_tap(text),
        parse_frac_lines(text),
    ):
        if part["suites"] or part["total"]:
            merge_counts(merged, part)
    return merged


def build_summary(
    *,
    sources: list[dict[str, Any]],
    generated_at: str | None = None,
    extra_notes: list[str] | None = None,
) -> dict[str, Any]:
    totals = empty_counts()
    by_source: list[dict[str, Any]] = []
    for item in sources:
        counts = item["counts"]
        merge_counts(totals, counts)
        by_source.append(
            {
                "name": item["name"],
                "kind": item.get("kind", "unknown"),
                "counts": counts,
            }
        )
    notes = [
        "Machine-generated counts; prefer this over hand-copied panorama baselines.",
        "Absence of this file means docs/panorama/11-test-matrix.md historical numbers apply.",
    ]
    for note in extra_notes or []:
        note = note.strip()
        if note and note not in notes:
            notes.append(note)
    return {
        "schema_version": "1.0",
        "generated_at": generated_at or utc_now(),
        "tool": "scripts/generate-test-matrix-summary.py",
        "task_ids": ["Q08"],
        "counts": totals,
        "sources": by_source,
        "notes": notes,
    }


def render_markdown(summary: dict[str, Any]) -> str:
    c = summary["counts"]
    lines = [
        "# Test matrix summary (generated)",
        "",
        f"Generated at `{summary['generated_at']}` by `{summary['tool']}`.",
        "",
        "| Metric | Count |",
        "|---|---|",
        f"| passed | **{c.get('passed', 0)}** |",
        f"| failed | {c.get('failed', 0)} |",
        f"| ignored | {c.get('ignored', 0)} |",
        f"| total | {c.get('total', 0)} |",
        f"| suites | {c.get('suites', 0)} |",
        "",
        "## Sources",
        "",
    ]
    for src in summary.get("sources", []):
        sc = src["counts"]
        lines.append(
            f"- `{src['name']}` ({src.get('kind', '?')}): "
            f"{sc.get('passed', 0)} passed / {sc.get('failed', 0)} failed / "
            f"{sc.get('ignored', 0)} ignored"
        )
    notes = [n for n in summary.get("notes", []) if isinstance(n, str) and n.strip()]
    if notes:
        lines.append("")
        lines.append("## Notes")
        lines.append("")
        for note in notes:
            lines.append(f"- {note}")
    lines.append("")
    lines.append(
        "Hand-copied numbers in [11-test-matrix.md](../11-test-matrix.md) are a historical "
        "baseline; when this file exists, treat it as the live count summary."
    )
    lines.append("")
    return "\n".join(lines)


def write_outputs(summary: dict[str, Any], out_dir: Path) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "test-matrix-summary.json"
    md_path = out_dir / "test-matrix-summary.md"
    json_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(render_markdown(summary), encoding="utf-8")
    return json_path, md_path


def load_inputs(paths: list[Path], stdin_text: str | None) -> list[dict[str, Any]]:
    sources: list[dict[str, Any]] = []
    for path in paths:
        text = path.read_text(encoding="utf-8", errors="replace")
        hint = path.suffix.lstrip(".").lower()
        if path.name.endswith(".jsonl"):
            hint = "jsonl"
        counts = detect_and_parse(text, hint=hint)
        sources.append({"name": path.name, "kind": hint or "auto", "counts": counts})
    if stdin_text is not None and stdin_text.strip():
        counts = detect_and_parse(stdin_text)
        sources.append({"name": "stdin", "kind": "auto", "counts": counts})
    return sources


def self_test() -> int:
    cargo_sample = (
        "running 3 tests\n"
        "test a ... ok\n"
        "test result: ok. 3 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out\n"
        "test result: ok. 2 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out\n"
    )
    cargo = parse_cargo_text(cargo_sample)
    assert cargo == {"passed": 5, "failed": 1, "ignored": 1, "suites": 2, "total": 7}, cargo

    junit = parse_junit_xml(
        '<?xml version="1.0"?>'
        '<testsuites><testsuite name="t" tests="4" failures="1" errors="0" skipped="1">'
        "</testsuite></testsuites>"
    )
    assert junit["passed"] == 2 and junit["failed"] == 1 and junit["ignored"] == 1, junit

    node = parse_node_tap("# tests 10\n# pass 9\n# fail 1\n")
    assert node["passed"] == 9 and node["failed"] == 1 and node["total"] == 10, node

    nxt = parse_nextest_jsonl(
        '{"type":"suite","summary":{"passed":4,"failed":0,"ignored":1}}\n'
    )
    assert nxt["passed"] == 4 and nxt["ignored"] == 1 and nxt["suites"] == 1, nxt

    summary = build_summary(
        sources=[
            {"name": "cargo.txt", "kind": "txt", "counts": cargo},
            {"name": "junit.xml", "kind": "xml", "counts": junit},
        ],
        generated_at="2026-12-08T00:00:00Z",
    )
    assert summary["counts"]["passed"] == 7
    md = render_markdown(summary)
    assert "passed" in md and "cargo.txt" in md
    print("self-test ok")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "inputs",
        nargs="*",
        type=Path,
        help="cargo/nextest/junit/summary artifact paths",
    )
    parser.add_argument(
        "--stdin",
        action="store_true",
        help="also read one artifact from stdin",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=DEFAULT_OUT_DIR,
        help="directory for test-matrix-summary.{json,md}",
    )
    parser.add_argument(
        "--stdout-json",
        action="store_true",
        help="print summary JSON to stdout",
    )
    parser.add_argument(
        "--note",
        action="append",
        default=[],
        help="extra note to append (repeatable); use for capture scope",
    )
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        return self_test()

    stdin_text = sys.stdin.read() if args.stdin or (not args.inputs and not sys.stdin.isatty()) else None
    if not args.inputs and not (stdin_text and stdin_text.strip()):
        parser.error("provide input files and/or --stdin / piped cargo output")

    sources = load_inputs(args.inputs, stdin_text)
    summary = build_summary(sources=sources, extra_notes=args.note)
    json_path, md_path = write_outputs(summary, args.out_dir)
    if args.stdout_json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        print(json_path)
        print(md_path)
    return 0 if summary["counts"]["failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())

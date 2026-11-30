#!/usr/bin/env python3
"""Generate docs/THIRD_PARTY_LICENSES.md from `cargo metadata --format-version 1`
and enforce zero OpenSSL (`openssl`/`openssl-sys`) & zero required GPL/AGPL/SSPL compliance.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import subprocess
import sys
from collections import Counter
from dataclasses import dataclass

BANNED_CRATES = frozenset({"openssl", "openssl-sys"})

ALLOWED_SPDX_LICENSES = frozenset({
    "0BSD",
    "Apache-2.0",
    "Apache-2.0 WITH LLVM-exception",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "BSL-1.0",
    "CC0-1.0",
    "CDLA-Permissive-2.0",
    "ISC",
    "MIT",
    "MIT-0",
    "MPL-2.0",
    "Unicode-3.0",
    "Unlicense",
    "Zlib",
})

BANNED_LICENSE_RE = re.compile(r"^(?:A?GPL|L?GPL|SSPL|BUSL)(?:-|$)", re.IGNORECASE)
TOKEN_RE = re.compile(r"\(|\)|/|[^\s()/]+")


@dataclass(frozen=True)
class PackageInfo:
    name: str
    version: str
    license: str
    repository: str


@dataclass(frozen=True)
class AuditResult:
    packages: list[PackageInfo]
    openssl_violations: list[PackageInfo]
    license_violations: list[tuple[PackageInfo, str]]


def _tokenize_spdx(expr: str) -> list[str]:
    raw_tokens = TOKEN_RE.findall(expr)
    tokens: list[str] = []
    i = 0
    while i < len(raw_tokens):
        tok = raw_tokens[i]
        if (
            i + 2 < len(raw_tokens)
            and tok not in ("(", ")", "/", "AND", "OR")
            and raw_tokens[i + 1].upper() == "WITH"
            and raw_tokens[i + 2] not in ("(", ")", "/", "AND", "OR")
        ):
            tokens.append(f"{tok} WITH {raw_tokens[i + 2]}")
            i += 3
            continue
        if tok.upper() in ("AND", "OR"):
            tokens.append(tok.upper())
        elif tok == "/":
            tokens.append("OR")
        else:
            tokens.append(tok)
        i += 1
    return tokens


def evaluate_spdx_compliance(expr: str) -> tuple[bool, str]:
    """Evaluate an SPDX expression against the commercial allowlist & copyleft ban.

    Disjunctive `OR` / `/` expressions pass when at least one alternative is compliant
    (matching `cargo-deny`), while `AND` expressions require every component to comply.
    """
    stripped = (expr or "").strip()
    if not stripped:
        return False, "missing license expression"

    tokens = _tokenize_spdx(stripped)
    pos = 0

    def parse_or() -> tuple[bool, list[str]]:
        ok, reasons = parse_and()
        nonlocal pos
        while pos < len(tokens) and tokens[pos] == "OR":
            pos += 1
            r_ok, r_reasons = parse_and()
            if ok or r_ok:
                ok = True
                reasons = []
            else:
                reasons = reasons + r_reasons
        return ok, reasons

    def parse_and() -> tuple[bool, list[str]]:
        ok, reasons = parse_primary()
        nonlocal pos
        while pos < len(tokens) and tokens[pos] == "AND":
            pos += 1
            r_ok, r_reasons = parse_primary()
            ok = ok and r_ok
            if not ok:
                reasons = ([] if ok else reasons) + ([] if r_ok else r_reasons)
        return ok, reasons

    def parse_primary() -> tuple[bool, list[str]]:
        nonlocal pos
        if pos >= len(tokens):
            return False, ["unexpected end of license expression"]
        tok = tokens[pos]
        if tok == "(":
            pos += 1
            res = parse_or()
            if pos < len(tokens) and tokens[pos] == ")":
                pos += 1
            else:
                return False, ["unclosed parenthesis in license expression"]
            return res
        pos += 1
        if BANNED_LICENSE_RE.match(tok):
            return False, [f"banned copyleft license '{tok}'"]
        if tok not in ALLOWED_SPDX_LICENSES:
            return False, [f"unapproved license '{tok}'"]
        return True, []

    compliant, failure_reasons = parse_or()
    if pos != len(tokens):
        return False, f"unexpected trailing SPDX token '{tokens[pos]}'"
    return compliant, "; ".join(dict.fromkeys(failure_reasons))


def collect_third_party_packages(repo_root: pathlib.Path) -> list[PackageInfo]:
    proc = subprocess.run(
        ["cargo", "metadata", "--format-version", "1"],
        cwd=repo_root,
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    meta = json.loads(proc.stdout)
    workspace_ids = set(meta.get("workspace_members", []))

    packages: list[PackageInfo] = []
    for pkg in meta.get("packages", []):
        if pkg.get("id") in workspace_ids:
            continue
        if pkg.get("source") is None:
            continue
        packages.append(
            PackageInfo(
                name=pkg["name"],
                version=pkg["version"],
                license=(pkg.get("license") or "").strip(),
                repository=(pkg.get("repository") or "").strip(),
            )
        )
    packages.sort(key=lambda p: (p.name.lower(), p.version))
    return packages


def audit_packages(packages: list[PackageInfo]) -> AuditResult:
    openssl_violations = [p for p in packages if p.name.lower() in BANNED_CRATES]
    license_violations: list[tuple[PackageInfo, str]] = []
    for pkg in packages:
        ok, reason = evaluate_spdx_compliance(pkg.license)
        if not ok:
            license_violations.append((pkg, reason))
    return AuditResult(
        packages=packages,
        openssl_violations=openssl_violations,
        license_violations=license_violations,
    )


def _escape_md_cell(val: str) -> str:
    return val.replace("|", "\\|").replace("\n", " ").strip()


def render_markdown(audit: AuditResult) -> str:
    packages = audit.packages
    dist = Counter(pkg.license or "UNKNOWN" for pkg in packages)
    sorted_dist = sorted(dist.items(), key=lambda kv: (-kv[1], kv[0]))

    lines: list[str] = [
        "# Third-Party Open-Source Licenses (`wpmmcc-dev`)",
        "",
        "Generated automatically from `cargo metadata --format-version 1` by `scripts/generate-third-party-licenses.py`.",
        "",
        "## Compliance Summary",
        "",
        "| Check | Result | Policy |",
        "| --- | --- | --- |",
        f"| Total Resolved Third-Party Rust Crates | `{len(packages)}` | Workspace members excluded |",
        f"| Unique SPDX License Expressions | `{len(dist)}` | Verified against `deny.toml` permissive allowlist |",
        f"| Banned OpenSSL Crates (`openssl`, `openssl-sys`) | `{len(audit.openssl_violations)}` | Must equal `0` (pure `rustls` + `ring`) |",
        f"| Banned Copyleft Dependencies (`GPL` / `AGPL` / `SSPL` required) | `{len(audit.license_violations)}` | Must equal `0` |",
        "",
        "## License Distribution",
        "",
        "| License Expression | Crate Count |",
        "| --- | ---: |",
    ]
    for lic, count in sorted_dist:
        lines.append(f"| `{_escape_md_cell(lic)}` | {count} |")

    lines.extend([
        "",
        "## Resolved Third-Party Rust Crates",
        "",
        "| Crate | Version | License | Repository |",
        "| --- | --- | --- | --- |",
    ])
    for pkg in packages:
        name = _escape_md_cell(pkg.name)
        ver = _escape_md_cell(pkg.version)
        lic = _escape_md_cell(pkg.license or "UNKNOWN")
        repo = _escape_md_cell(pkg.repository) if pkg.repository else "-"
        lines.append(f"| `{name}` | `{ver}` | `{lic}` | {repo} |")

    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Audit Cargo third-party dependencies for zero OpenSSL / zero GPL compliance and generate docs/THIRD_PARTY_LICENSES.md."
    )
    parser.add_argument(
        "--repo-root",
        type=pathlib.Path,
        default=pathlib.Path(__file__).resolve().parent.parent,
        help="Repository root path (defaults to parent of scripts/)",
    )
    parser.add_argument(
        "--output",
        type=pathlib.Path,
        default=None,
        help="Output Markdown path (default: <repo-root>/docs/THIRD_PARTY_LICENSES.md)",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify compliance and check whether output file is up-to-date without writing.",
    )
    args = parser.parse_args()

    repo_root = args.repo_root.resolve()
    out_path = (args.output or (repo_root / "docs" / "THIRD_PARTY_LICENSES.md")).resolve()

    packages = collect_third_party_packages(repo_root)
    audit = audit_packages(packages)

    if audit.openssl_violations or audit.license_violations:
        for pkg in audit.openssl_violations:
            print(
                f"COMPLIANCE_ERROR: banned OpenSSL dependency resolved: {pkg.name} {pkg.version}",
                file=sys.stderr,
            )
        for pkg, reason in audit.license_violations:
            print(
                f"COMPLIANCE_ERROR: license policy violation for {pkg.name} {pkg.version} ({pkg.license}): {reason}",
                file=sys.stderr,
            )
        return 1

    rendered = render_markdown(audit)

    if args.check:
        if not out_path.is_file():
            print(f"LICENSE_DOC_MISSING: {out_path}", file=sys.stderr)
            return 1
        existing = out_path.read_text(encoding="utf-8")
        if existing != rendered:
            print(
                f"LICENSE_DOC_DRIFT: {out_path} differs from freshly generated output. Run scripts/generate-third-party-licenses.py.",
                file=sys.stderr,
            )
            return 1
        print(f"THIRD_PARTY_LICENSES_CHECK_OK crates={len(packages)} openssl=0 banned_licenses=0")
        return 0

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(rendered, encoding="utf-8")
    print(
        f"GENERATED {out_path} crates={len(packages)} unique_licenses={len({p.license for p in packages})} openssl=0 banned_licenses=0"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

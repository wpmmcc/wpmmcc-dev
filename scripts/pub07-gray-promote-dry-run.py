#!/usr/bin/env python3
"""PUB-07 gray→full promote helper (manual / ops only).

Honesty contract
----------------
* This script does **NOT** schedule, cron, or auto-promote anything.
* Scheduler/cron auto-promote remains product-deferred (PUB-07 open item).
* Default mode is dry-run: print the planned admin promote URL (+ optional
  notify sample query params). No HTTP mutate unless ``--apply``.
* Admin promote response already includes ``notify_dry_run`` (mail never sent).

Auth / base URL
---------------
* Base URL: ``WPMMCC_CLOUD_API_URL`` (or ``--base-url``).
* Admin secret header ``X-Admin-Secret``: ``WPMMCC_ADMIN_SECRET`` or alias
  ``WPMMCC_ADMIN_TOKEN`` (same value; token name is ops-friendly).

There is **no** dedicated list-gray admin API. Operators identify candidates by
comparing ``templates.latest_version`` vs rows in ``template_versions`` (SQLite/
Postgres) or by knowing a gray publish version, then call promote.

Examples
--------
  # Print planned curl (no network)
  python3 scripts/pub07-gray-promote-dry-run.py \\
      --template-id tpl_xxx --version 1.2.0

  # Health probe only
  python3 scripts/pub07-gray-promote-dry-run.py --check \\
      --base-url http://127.0.0.1:8787

  # Mutating promote (requires env + --apply)
  WPMMCC_CLOUD_API_URL=https://api.example \\
  WPMMCC_ADMIN_TOKEN=… \\
  python3 scripts/pub07-gray-promote-dry-run.py \\
      --template-id tpl_xxx --version 1.2.0 \\
      --percent 10 --seed 0 --apply
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlencode


PROMOTE_PATH = "/v1/admin/templates/{id}/versions/{version}/promote"
HEALTH_PATH = "/health"


def _admin_secret() -> str | None:
    for key in ("WPMMCC_ADMIN_SECRET", "WPMMCC_ADMIN_TOKEN"):
        val = (os.environ.get(key) or "").strip()
        if val:
            return val
    return None


def _base_url(cli: str | None) -> str | None:
    raw = (cli or os.environ.get("WPMMCC_CLOUD_API_URL") or "").strip().rstrip("/")
    return raw or None


def _promote_url(
    base: str,
    template_id: str,
    version: str,
    percent: int | None,
    seed: int | None,
) -> str:
    path = PROMOTE_PATH.format(id=template_id, version=version)
    query: dict[str, str] = {}
    if percent is not None:
        query["gray_sample_percent"] = str(percent)
    if seed is not None:
        query["gray_sample_seed"] = str(seed)
    if query:
        return f"{base}{path}?{urlencode(query)}"
    return f"{base}{path}"


def _print_ops_howto() -> None:
    print(
        """
How to find gray (non-latest) candidates
----------------------------------------
No list-gray HTTP endpoint exists. Typical ops steps:

1. Read current latest:
     SELECT id, latest_version FROM templates WHERE id = '<tpl_id>';
2. List stored versions (any not equal to latest are gray / non-promoted):
     SELECT version, created_at FROM template_versions
      WHERE template_id = '<tpl_id>' ORDER BY created_at;
3. Promote a stored version (response includes notify_dry_run; no mail):
     POST /v1/admin/templates/{id}/versions/{version}/promote
     Optional query: gray_sample_percent (default 10), gray_sample_seed (default 0)

This script only wraps that promote call; it never schedules auto-promote.
""".strip()
    )


def _http_json(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout: float = 15.0,
) -> tuple[int, Any]:
    req = urllib.request.Request(url, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            try:
                parsed: Any = json.loads(body) if body else None
            except json.JSONDecodeError:
                parsed = body
            return int(resp.status), parsed
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(body) if body else None
        except json.JSONDecodeError:
            parsed = body
        return int(exc.code), parsed


def cmd_check(base: str) -> int:
    url = f"{base}{HEALTH_PATH}"
    print(f"# GET {url}")
    status, payload = _http_json("GET", url)
    print(json.dumps({"http_status": status, "body": payload}, ensure_ascii=False, indent=2))
    if status != 200:
        return 1
    if isinstance(payload, dict) and payload.get("ok") is True:
        return 0
    return 1


def cmd_dry_run_or_apply(
    *,
    base: str | None,
    template_id: str,
    version: str,
    percent: int | None,
    seed: int | None,
    apply: bool,
) -> int:
    placeholder_base = base or "https://<WPMMCC_CLOUD_API_URL>"
    url = _promote_url(placeholder_base, template_id, version, percent, seed)
    secret = _admin_secret()

    print("# PUB-07 manual promote — does NOT schedule/cron anything")
    print(f"# mode={'apply' if apply else 'dry-run'}")
    print(f"POST {url}")
    print("Header: X-Admin-Secret: <WPMMCC_ADMIN_SECRET|WPMMCC_ADMIN_TOKEN>")
    if percent is not None or seed is not None:
        print(
            f"# notify sample query: gray_sample_percent={percent!s} "
            f"gray_sample_seed={seed!s} (response-only; no mail)"
        )
    print()
    print("# equivalent curl:")
    curl = (
        f'curl -sS -X POST "{url}" \\\n'
        f'  -H "X-Admin-Secret: ${{WPMMCC_ADMIN_SECRET:-$WPMMCC_ADMIN_TOKEN}}"'
    )
    print(curl)
    print()

    if not apply:
        _print_ops_howto()
        return 0

    if not base:
        print(
            "error: --apply requires WPMMCC_CLOUD_API_URL or --base-url",
            file=sys.stderr,
        )
        return 2
    if not secret:
        print(
            "error: --apply requires WPMMCC_ADMIN_SECRET or WPMMCC_ADMIN_TOKEN",
            file=sys.stderr,
        )
        return 2

    real_url = _promote_url(base, template_id, version, percent, seed)
    status, payload = _http_json(
        "POST",
        real_url,
        headers={"X-Admin-Secret": secret, "Accept": "application/json"},
    )
    print(json.dumps({"http_status": status, "body": payload}, ensure_ascii=False, indent=2))
    return 0 if 200 <= status < 300 else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "PUB-07 gray→full promote dry-run / manual apply. "
            "Does not schedule anything; cron auto-promote still open."
        )
    )
    parser.add_argument(
        "--base-url",
        default=None,
        help="Cloud API base (default: WPMMCC_CLOUD_API_URL)",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="GET /health only (requires base URL)",
    )
    parser.add_argument("--template-id", default=None, help="Template id for promote")
    parser.add_argument("--version", default=None, help="Stored SemVer to promote")
    parser.add_argument(
        "--percent",
        type=int,
        default=None,
        help="Optional gray_sample_percent query (notify dry-run preview)",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=None,
        help="Optional gray_sample_seed query (notify dry-run preview)",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Actually POST promote (requires base URL + admin secret env)",
    )
    args = parser.parse_args(argv)

    base = _base_url(args.base_url)

    if args.check:
        if not base:
            print(
                "error: --check requires WPMMCC_CLOUD_API_URL or --base-url",
                file=sys.stderr,
            )
            return 2
        return cmd_check(base)

    if not args.template_id or not args.version:
        parser.print_help()
        print()
        _print_ops_howto()
        print(
            "\nerror: provide --template-id and --version "
            "(or use --check)",
            file=sys.stderr,
        )
        return 2

    return cmd_dry_run_or_apply(
        base=base,
        template_id=args.template_id,
        version=args.version,
        percent=args.percent,
        seed=args.seed,
        apply=args.apply,
    )


if __name__ == "__main__":
    raise SystemExit(main())

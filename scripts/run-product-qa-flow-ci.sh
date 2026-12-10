#!/usr/bin/env bash
# GAP-FLOW-03: pipefail so a failing orchestrator cannot exit 0 via `tee`.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN_DIR="${1:-$ROOT/target/debug}"
REPORT="${WPMMCC_QA_FLOW_REPORT:-$ROOT/docs/local-product-qa-flow-report.ci-smoke.json}"
LOG="${REPORT%.json}.log"

python3 "$ROOT/scripts/run-product-qa-flow.py" \
  --suite ci-smoke \
  --bin-dir "$BIN_DIR" \
  --skip-containers \
  --report "$REPORT" \
  | tee "$LOG"

python3 - "$REPORT" <<'PY'
import json, sys
from pathlib import Path

p = Path(sys.argv[1])
data = json.loads(p.read_text(encoding="utf-8"))
ok = bool(data.get("ok"))
print(f"ci-smoke report ok={ok} pass={data.get('passed')} fail={data.get('failed')}")
sys.exit(0 if ok else 1)
PY

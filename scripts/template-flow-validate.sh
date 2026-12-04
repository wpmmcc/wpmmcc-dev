#!/usr/bin/env bash
# Pack a minimal fixture .tplpkg and run `template validate` for CI (W2.4).
set -euo pipefail

BIN=""
LEVEL="instantiate"
BUNDLE_OUT="validation-bundle.json"
ALLOW_FAIL=0
PROFILE="ci-template-flow"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wpmmcc-tpl-flow.XXXXXX")"
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT

while [[ $# -gt 0 ]]; do
  case "$1" in
    --bin) BIN="$2"; shift 2 ;;
    --level) LEVEL="$2"; shift 2 ;;
    --bundle-out) BUNDLE_OUT="$2"; shift 2 ;;
    --allow-fail) ALLOW_FAIL=1; shift ;;
    --profile) PROFILE="$2"; shift 2 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

if [[ -z "$BIN" || ! -x "$BIN" ]]; then
  echo "missing executable --bin ($BIN)" >&2
  exit 2
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 required" >&2
  exit 2
fi

SRC="$WORK/project"
mkdir -p "$SRC"
"$BIN" --json --profile "$PROFILE" init \
  --dir "$SRC" \
  --name "CI Flow Demo" \
  --project-type web >/dev/null

PKG="$WORK/demo.tplpkg"
"$BIN" --json --profile "$PROFILE" --project-dir "$SRC" template pack \
  --output "$PKG" \
  --id "ci-flow-demo" \
  --name "CI Flow Demo" \
  --version "1.0.0" \
  --description "template-flow-6platform fixture" >/dev/null

RAW_OUT="$WORK/validate.json"
set +e
"$BIN" --json --profile "$PROFILE" template validate \
  --file "$PKG" \
  --level "$LEVEL" \
  --bundle-out "$BUNDLE_OUT" >"$RAW_OUT"
RC=$?
set -e

if [[ ! -f "$BUNDLE_OUT" ]]; then
  python3 - <<PY
import json, pathlib, sys
raw = pathlib.Path("$RAW_OUT").read_text(encoding="utf-8")
try:
    env = json.loads(raw)
except Exception as e:
    print("validate output not JSON:", e, file=sys.stderr)
    sys.exit(1)
data = env.get("data") or {}
bundle = data.get("bundle")
if not bundle:
    print("no bundle in validate response", file=sys.stderr)
    sys.exit(1)
pathlib.Path("$BUNDLE_OUT").write_text(json.dumps(bundle, indent=2), encoding="utf-8")
PY
fi

if [[ ! -f "$BUNDLE_OUT" ]]; then
  echo "Validation Bundle was not written to $BUNDLE_OUT" >&2
  exit 1
fi

if [[ "$LEVEL" == "instantiate" || "$LEVEL" == "static" ]]; then
  if [[ "$RC" -ne 0 ]]; then
    echo "template validate failed (rc=$RC) for level=$LEVEL" >&2
    cat "$RAW_OUT" >&2 || true
    exit "$RC"
  fi
  python3 - <<PY
import json, sys
env=json.load(open("$RAW_OUT",encoding="utf-8"))
if not env.get("ok"):
    print(env, file=sys.stderr)
    sys.exit(1)
data=env.get("data") or {}
if not data.get("passed"):
    print("validate report passed=false:", data.get("errors"), file=sys.stderr)
    sys.exit(1)
print("OK level=$LEVEL passed=true sha=", (data.get("bundle") or {}).get("package_sha256","")[:16])
PY
elif [[ "$ALLOW_FAIL" -eq 1 ]]; then
  echo "allow-fail: level=$LEVEL rc=$RC"
  exit 0
else
  exit "$RC"
fi

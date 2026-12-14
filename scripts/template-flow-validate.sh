#!/usr/bin/env bash
# Pack a fixture .tplpkg and run `template validate` for CI (W2.4).
set -euo pipefail

BIN=""
LEVEL="instantiate"
BUNDLE_OUT="validation-bundle.json"
ALLOW_FAIL=0
PROFILE="ci-template-flow"
COMPOSE_FIXTURE=0
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wpmmcc-tpl-flow.XXXXXX")"
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT

native_path() {
  if command -v cygpath >/dev/null 2>&1; then
    cygpath -am -- "$1"
  else
    printf '%s\n' "$1"
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --bin) BIN="$2"; shift 2 ;;
    --level) LEVEL="$2"; shift 2 ;;
    --bundle-out) BUNDLE_OUT="$2"; shift 2 ;;
    --allow-fail) ALLOW_FAIL=1; shift ;;
    --profile) PROFILE="$2"; shift 2 ;;
    --compose-fixture) COMPOSE_FIXTURE=1; shift ;;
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

OFFICIAL_OUT="$WORK/official-list.json"
"$BIN" --json --profile "$PROFILE" template official-list >"$OFFICIAL_OUT"
python3 - "$(native_path "$OFFICIAL_OUT")" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as f:
    env = json.load(f)
assert env.get("ok"), f"official-list failed: {env}"
tpls = (env.get("data") or {}).get("templates") or []
assert len(tpls) == 45, f"expected 45 built-in official templates, got {len(tpls)}"
assert all(t.get("primary_category") and t["primary_category"] != "general" and t.get("category") for t in tpls), "invalid L1/L2 metadata in official-list"
print(f"Verified 45 built-in official templates with two-tier categories ({len(tpls)} items)")
PY

SRC="$WORK/project"
mkdir -p "$SRC"
SRC_NATIVE="$(native_path "$SRC")"

INIT_NAME="CI Flow Demo"
INIT_TYPE="web"
if [[ "$COMPOSE_FIXTURE" -eq 1 ]]; then
  INIT_NAME="CI LC Smoke"
  INIT_TYPE="script"
fi

"$BIN" --json --profile "$PROFILE" init \
  --dir "$SRC_NATIVE" \
  --name "$INIT_NAME" \
  --project-type "$INIT_TYPE" >/dev/null

if [[ "$COMPOSE_FIXTURE" -eq 1 ]]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  # Overlay pinned compose fixture onto the initialized project.
  bash "$SCRIPT_DIR/template-lc-fixture.sh" --out-dir "$SRC"
fi

PKG="$WORK/demo.tplpkg"
PKG_NATIVE="$(native_path "$PKG")"
BUNDLE_NATIVE="$(native_path "$BUNDLE_OUT")"
"$BIN" --json --profile "$PROFILE" --project-dir "$SRC_NATIVE" template pack \
  --output "$PKG_NATIVE" \
  --id "ci-flow-demo" \
  --name "CI Flow Demo" \
  --version "1.0.0" \
  --primary-category "app-backend" \
  --category "fullstack" \
  --description "template-flow-6platform fixture" >/dev/null

RAW_OUT="$WORK/validate.json"
RAW_NATIVE="$(native_path "$RAW_OUT")"
export WPMMCC_VALIDATE_LC_SMOKE="${WPMMCC_VALIDATE_LC_SMOKE:-1}"

set +e
"$BIN" --json --profile "$PROFILE" template validate \
  --file "$PKG_NATIVE" \
  --level "$LEVEL" \
  --bundle-out "$BUNDLE_NATIVE" >"$RAW_OUT"
RC=$?
set -e

if [[ ! -f "$BUNDLE_OUT" ]]; then
  python3 - "$RAW_NATIVE" "$BUNDLE_NATIVE" <<'PY'
import json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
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
pathlib.Path(sys.argv[2]).write_text(json.dumps(bundle, indent=2), encoding="utf-8")
PY
fi

if [[ ! -f "$BUNDLE_OUT" ]]; then
  echo "Validation Bundle was not written to $BUNDLE_OUT" >&2
  exit 1
fi

require_pass() {
  if [[ "$RC" -ne 0 ]]; then
    echo "template validate failed (rc=$RC) for level=$LEVEL" >&2
    cat "$RAW_OUT" >&2 || true
    exit "$RC"
  fi
  python3 - "$RAW_NATIVE" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as f:
    env = json.load(f)
if not env.get("ok"):
    print(env, file=sys.stderr)
    sys.exit(1)
data=env.get("data") or {}
if not data.get("passed"):
    print("validate report passed=false:", data.get("errors"), file=sys.stderr)
    sys.exit(1)
bundle=data.get("bundle") or {}
level=bundle.get("level")
smoke=bundle.get("smoke_results") or []
print("OK level=%s passed=true smoke=%s sha=%s" % (
    level, len(smoke), (bundle.get("package_sha256") or "")[:16]))
if level in ("env_live",):
    if not smoke:
        print("env_live requires non-empty smoke_results", file=sys.stderr)
        sys.exit(1)
    if not any(s.get("passed") for s in smoke):
        print("env_live requires at least one passed smoke result", file=sys.stderr)
        sys.exit(1)
PY
}

if [[ "$LEVEL" == "instantiate" || "$LEVEL" == "static" ]]; then
  require_pass
elif [[ "$LEVEL" == "env_live" || "$LEVEL" == "env-live" || "$LEVEL" == "l-c" ]]; then
  if [[ "$ALLOW_FAIL" -eq 1 ]]; then
    echo "allow-fail: level=$LEVEL rc=$RC"
    exit 0
  fi
  require_pass
else
  if [[ "$ALLOW_FAIL" -eq 1 ]]; then
    echo "allow-fail: level=$LEVEL rc=$RC"
    exit 0
  fi
  exit "$RC"
fi

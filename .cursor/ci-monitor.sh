#!/usr/bin/env bash
# Watch CI Fast + Nightly(6-OS) + Template Flow(6-OS) + Full Client+Portal(6-OS).
# Usage: bash .cursor/ci-monitor.sh [nightly_run_id] [interval_secs]
# If nightly_run_id omitted, picks the latest Nightly on BRANCH.
set -uo pipefail
REPO=wpmmcc/wpmmcc-dev
BRANCH=test/compose-inventory-runner
NIGHTLY_ID="${1:-}"
INTERVAL="${2:-90}"
STATE_FILE=/tmp/wpmmcc-ci-monitor-state.json
LOG_TAG="ci-monitor"

pick_latest() {
  local workflow="$1"
  gh run list --repo "$REPO" --branch "$BRANCH" --workflow "$workflow" --limit 1 \
    --json databaseId,status,conclusion,headSha,url 2>/dev/null \
    | python3 -c 'import json,sys; a=json.load(sys.stdin); print(json.dumps(a[0] if a else {}))'
}

if [[ -z "$NIGHTLY_ID" ]]; then
  NIGHTLY_ID=$(pick_latest "Nightly E2E (L4 / L5 / L6 6-Platform Cross-OS)" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin).get("databaseId") or "")')
fi

echo "CI_MONITOR_STARTED nightly=${NIGHTLY_ID:-none} interval=${INTERVAL}s branch=$BRANCH"
LAST_SIG=""

tick() {
  local TS HEAD FAST_JSON TPL_JSON N_JSON
  TS=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  HEAD=$(gh api "repos/$REPO/commits/$BRANCH" --jq '.sha' 2>/dev/null || echo unknown)
  FAST_JSON=$(pick_latest "CI Fast Gates")
  TPL_JSON=$(pick_latest "Template Flow 6-Platform (L-B / L-C evidence)")
  FULL_JSON=$(pick_latest "Full 6-OS Client + Portal Deep E2E")
  if [[ -n "$NIGHTLY_ID" ]]; then
    N_JSON=$(gh run view "$NIGHTLY_ID" --repo "$REPO" --json status,conclusion,jobs,headSha,url,name 2>/dev/null || echo '{}')
  else
    N_JSON='{}'
  fi

  EVAL=$(
    NIGHTLY_ID="${NIGHTLY_ID:-}" HEAD="$HEAD" TS="$TS" \
    N_JSON="$N_JSON" FAST_JSON="$FAST_JSON" TPL_JSON="$TPL_JSON" FULL_JSON="$FULL_JSON" python3 - <<'PY'
import json, os

head = (os.environ.get("HEAD") or "").strip()
head7 = head[:7]
n = json.loads(os.environ.get("N_JSON") or "{}")
fast = json.loads(os.environ.get("FAST_JSON") or "{}")
tpl = json.loads(os.environ.get("TPL_JSON") or "{}")
full = json.loads(os.environ.get("FULL_JSON") or "{}")
jobs = n.get("jobs") or []
fail = [j["name"] for j in jobs if j.get("conclusion") in ("failure", "cancelled")]
done_jobs = sum(1 for j in jobs if j.get("status") == "completed")
running = [j["name"] for j in jobs if j.get("status") == "in_progress"]
n_sha = (n.get("headSha") or "")[:7]
fast_sha = (fast.get("headSha") or "")[:7]
tpl_sha = (tpl.get("headSha") or "")[:7]
full_sha = (full.get("headSha") or "")[:7]
n_ok = (n.get("status") == "completed" and n.get("conclusion") == "success")
fast_ok = (fast.get("status") == "completed" and fast.get("conclusion") == "success" and fast_sha == head7)
tpl_ok = (tpl.get("status") == "completed" and tpl.get("conclusion") == "success" and tpl_sha == head7)
# Full 6OS is optional until first dispatch on HEAD; require green only when present on HEAD.
full_present = bool(full.get("databaseId") and full_sha == head7)
full_ok = (not full_present) or (
    full.get("status") == "completed" and full.get("conclusion") == "success"
)
n_on_head = (not n_sha) or (n_sha == head7)
all_ok = bool(n_ok and fast_ok and tpl_ok and full_ok and n_on_head and not fail)
any_fail = bool(
    fail
    or n.get("conclusion") in ("failure", "cancelled")
    or (fast.get("conclusion") in ("failure", "cancelled") and fast_sha == head7)
    or (tpl.get("conclusion") in ("failure", "cancelled") and tpl_sha == head7)
    or (full_present and full.get("conclusion") in ("failure", "cancelled"))
)
payload = {
    "prompt": "CI monitor: Fast+Nightly+TemplateFlow+FullClientPortal(6OS); fail→fix; all green on HEAD→stop.",
    "ts": os.environ["TS"],
    "head": head7,
    "nightly_id": os.environ.get("NIGHTLY_ID") or None,
    "nightly_status": n.get("status") or "",
    "nightly_conclusion": n.get("conclusion") or "",
    "nightly_sha": n_sha,
    "nightly_on_head": n_on_head,
    "done": done_jobs,
    "total": len(jobs),
    "fail_jobs": fail,
    "running": running,
    "fast_id": fast.get("databaseId"),
    "fast_status": fast.get("status"),
    "fast_conclusion": fast.get("conclusion"),
    "fast_sha": fast_sha,
    "tpl_id": tpl.get("databaseId"),
    "tpl_status": tpl.get("status"),
    "tpl_conclusion": tpl.get("conclusion"),
    "tpl_sha": tpl_sha,
    "full_id": full.get("databaseId"),
    "full_status": full.get("status"),
    "full_conclusion": full.get("conclusion"),
    "full_sha": full_sha,
    "gates": {
        "ci_fast_linux": fast_ok,
        "nightly_6os": n_ok and n_on_head,
        "template_flow_6os": tpl_ok,
        "full_client_portal_6os": full_ok if full_present else None,
    },
}
print(json.dumps(payload, ensure_ascii=False))
print("---META---")
print(json.dumps({
    "fail": any_fail,
    "done": all_ok,
    "sig": "|".join([
        n.get("status") or "",
        n.get("conclusion") or "",
        str(done_jobs),
        ",".join(fail),
        fast.get("conclusion") or "",
        tpl.get("conclusion") or "",
        full.get("conclusion") or "",
        head7,
    ]),
}, ensure_ascii=False))
PY
  )

  local PAYLOAD META FAIL DONE SIG
  PAYLOAD=$(echo "$EVAL" | sed '/^---META---$/,$d')
  META=$(echo "$EVAL" | sed -n '/^---META---$/,$p' | tail -n +2)
  echo "$PAYLOAD" > "$STATE_FILE"
  FAIL=$(echo "$META" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("fail"))')
  DONE=$(echo "$META" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("done"))')
  SIG=$(echo "$META" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("sig"))')

  if [[ "$FAIL" == "True" ]]; then
    echo "AGENT_LOOP_TICK_ci_fail $PAYLOAD"
  elif [[ "$DONE" == "True" ]]; then
    echo "AGENT_LOOP_TICK_ci_done $PAYLOAD"
    echo "CI_MONITOR_EXIT success"
    exit 0
  elif [[ "$SIG" != "$LAST_SIG" ]]; then
    echo "AGENT_LOOP_TICK_ci_progress $PAYLOAD"
  else
    echo "CI_MONITOR_HEARTBEAT $SIG"
  fi
  LAST_SIG="$SIG"
}

# Immediate first tick (do not wait INTERVAL before knowing config is alive).
tick
while true; do
  sleep "$INTERVAL" || exit 1
  tick
done

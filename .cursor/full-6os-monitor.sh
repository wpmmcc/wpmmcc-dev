#!/usr/bin/env bash
# Poll Full 6-OS Client+Portal run; emit AGENT_LOOP_TICK_* for the agent.
# Usage: bash .cursor/full-6os-monitor.sh [run_id] [interval_secs]
set -uo pipefail
REPO=wpmmcc/wpmmcc-dev
BRANCH=test/compose-inventory-runner
WORKFLOW="Full 6-OS Client + Portal Deep E2E"
RUN_ID="${1:-}"
INTERVAL="${2:-90}"
STATE=/tmp/wpmmcc-full6os-monitor-state.json
LOG=/tmp/wpmmcc-full6os-monitor.log

pick_run() {
  if [[ -n "$RUN_ID" ]]; then
    echo "$RUN_ID"
    return
  fi
  gh run list --repo "$REPO" --branch "$BRANCH" --workflow "$WORKFLOW" --limit 1 \
    --json databaseId -q '.[0].databaseId // empty'
}

RUN_ID="$(pick_run)"
if [[ -z "$RUN_ID" ]]; then
  echo "AGENT_LOOP_TICK_full6os_fail {\"prompt\":\"Full 6-OS monitor: no run id; dispatch workflow and restart monitor.\",\"run_id\":null}"
  exit 1
fi

echo "FULL6OS_MONITOR_STARTED run=$RUN_ID interval=${INTERVAL}s" | tee -a "$LOG"

while true; do
  TS=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  RAW=$(gh run view "$RUN_ID" --repo "$REPO" --json status,conclusion,headSha,url,jobs,displayTitle 2>/dev/null || echo '{}')
  EVAL=$(
    RUN_ID="$RUN_ID" TS="$TS" RAW="$RAW" python3 - <<'PY'
import json, os, subprocess, textwrap

run_id = os.environ["RUN_ID"]
raw = json.loads(os.environ.get("RAW") or "{}")
jobs = raw.get("jobs") or []
fail = [j for j in jobs if j.get("conclusion") in ("failure", "cancelled", "timed_out")]
running = [j.get("name") for j in jobs if j.get("status") == "in_progress"]
queued = [j.get("name") for j in jobs if j.get("status") == "queued"]
done = sum(1 for j in jobs if j.get("status") == "completed")
head = (raw.get("headSha") or "")[:7]
status = raw.get("status") or ""
conclusion = raw.get("conclusion") or ""
url = raw.get("url") or ""

failed_steps = []
for j in fail:
    jid = j.get("databaseId")
    name = j.get("name")
    # Pull failed step names cheaply via gh
    try:
        # Prefer job annotation view (works while sibling matrix cells still run).
        view = subprocess.check_output(
            ["gh", "run", "view", str(run_id), "--repo", "wpmmcc/wpmmcc-dev", "--job", str(jid)],
            text=True,
            timeout=90,
        )
        bad = []
        for line in view.splitlines():
            s = line.strip()
            if s.startswith("X "):
                bad.append({"name": s[2:].split(" in ")[0].strip(), "conclusion": "failure"})
        if not bad:
            bad = [{"name": "<see job log>", "conclusion": "failure"}]
    except Exception as e:
        bad = [{"name": f"<step-query-error: {e}>", "conclusion": "error"}]
    failed_steps.append({"job": name, "job_id": jid, "steps": bad})

payload = {
    "prompt": (
        "Full 6-OS monitor tick: inspect run logs; if any matrix cell failed, pull failed step logs, fix code/workflow, commit+push, redispach Full 6-OS Client+Portal (and keep monitoring). If still running, summarize cell progress. If all 6 green, stop loop and report."
        if fail or conclusion in ("failure", "cancelled", "timed_out")
        else (
            "Full 6-OS monitor: all 6 runners green — stop monitor and report final URLs/artifacts."
            if status == "completed" and conclusion == "success"
            else "Full 6-OS monitor: still running — note which cells are queued/in_progress/done; do not stop."
        )
    ),
    "ts": os.environ["TS"],
    "run_id": int(run_id) if str(run_id).isdigit() else run_id,
    "url": url,
    "head": head,
    "status": status,
    "conclusion": conclusion,
    "done": done,
    "total": len(jobs),
    "running": running,
    "queued": queued,
    "fail_jobs": [j.get("name") for j in fail],
    "failed_steps": failed_steps,
}
print(json.dumps(payload, ensure_ascii=False))
kind = "fail" if (fail or conclusion in ("failure", "cancelled", "timed_out")) else (
    "done" if status == "completed" and conclusion == "success" else "progress"
)
print("---KIND---")
print(kind)
PY
  )
  PAYLOAD=$(echo "$EVAL" | sed '/^---KIND---$/,$d')
  KIND=$(echo "$EVAL" | sed -n '/^---KIND---$/,$p' | tail -n +2 | tr -d '\r')
  echo "$PAYLOAD" > "$STATE"
  echo "$PAYLOAD" >> "$LOG"
  case "$KIND" in
    fail)
      echo "AGENT_LOOP_TICK_full6os_fail $PAYLOAD"
      ;;
    done)
      echo "AGENT_LOOP_TICK_full6os_done $PAYLOAD"
      echo "FULL6OS_MONITOR_EXIT success"
      exit 0
      ;;
    *)
      echo "AGENT_LOOP_TICK_full6os_progress $PAYLOAD"
      ;;
  esac
  # Ignore EINTR/non-zero from sleep so the poll loop survives IDE/session signals.
  sleep "$INTERVAL" || true
done

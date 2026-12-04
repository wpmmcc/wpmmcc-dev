#!/usr/bin/env bash
# Build a tiny pinned-compose fixture project for L-C smoke (W2.4).
# Usage: template-lc-fixture.sh --out-dir DIR
set -euo pipefail

OUT=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --out-dir) OUT="$2"; shift 2 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

if [[ -z "$OUT" ]]; then
  echo "--out-dir required" >&2
  exit 2
fi

mkdir -p "$OUT/deploy" "$OUT/src" "$OUT/standards" "$OUT/.agents/skills/wpmmcc-workflow"

cat >"$OUT/AGENTS.md" <<'EOF'
# AGENTS for {{project_name}}
CI L-C smoke fixture.
EOF

cat >"$OUT/standards/constitution.md" <<'EOF'
# Constitution
No secrets in logs.
EOF

cat >"$OUT/.agents/skills/wpmmcc-workflow/SKILL.md" <<'EOF'
# Skill
Follow AGENTS.md.
EOF

# nginx:1.27-alpine is pinned (no floating tag). Host port 16379 for HTTP health.
cat >"$OUT/deploy/docker-compose.yml" <<'EOF'
services:
  cache:
    image: nginx:1.27-alpine
    ports:
      - "127.0.0.1:16379:80"
EOF

cat >"$OUT/workspace.toml" <<'EOF'
schema_version = "1.0"
profile = "script"

[[services]]
id = "cache"
label = "Nginx Smoke"
provider = "docker-compose"
workdir = "."
compose_file = "deploy/docker-compose.yml"
compose_service = "cache"
health_url = "http://127.0.0.1:16379/"
port = 16379
EOF

cat >"$OUT/src/main.py" <<'EOF'
print("lc-smoke-fixture")
EOF

echo "fixture ready at $OUT"

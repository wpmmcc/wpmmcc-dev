#!/usr/bin/env bash
# Automated PostgreSQL backup verification & restore drill script.
# Verifies SHA-256 + gzip integrity, restores into DRILL_DB_NAME (using DATABASE_URL
# or an ephemeral postgres:16-alpine Docker container), and asserts all core tables exist.
set -euo pipefail

EXPECTED_TABLES=(
  users
  sessions
  memberships
  relay_quotas
  billing_orders
  membership_grants
  quota_topup_batches
  billing_refund_events
  templates
  template_grants
  shared_projects
  admin_audit_logs
)

usage() {
  cat <<'EOF'
Usage:
  scripts/restore-drill.sh <BACKUP_FILE.sql.gz> [CHECKSUM_FILE.sha256]

Environment variables:
  BACKUP_FILE     Path to .sql.gz backup archive (unless passed as $1)
  CHECKSUM_FILE   Path to .sha256 checksum file (defaults to <BACKUP_FILE>.sha256)
  DRILL_DB_NAME   Temporary drill database name (default: wpmmcc_restore_drill)
  DATABASE_URL    Optional Postgres connection URI for an existing server.
                  If omitted, an ephemeral Docker postgres:16-alpine container is used.
  POSTGRES_IMAGE  Docker image when DATABASE_URL is omitted (default: postgres:16-alpine)
  KEEP_DRILL_DB   Set to 1 to skip dropping DRILL_DB_NAME when using DATABASE_URL
  MIN_USERS       Minimum expected row count in 'users' table (default: 0)
EOF
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  usage
  exit 0
fi

BACKUP_FILE="${BACKUP_FILE:-${1:-}}"
CHECKSUM_FILE="${CHECKSUM_FILE:-${2:-}}"
DRILL_DB_NAME="${DRILL_DB_NAME:-wpmmcc_restore_drill}"
DATABASE_URL="${DATABASE_URL:-}"
POSTGRES_IMAGE="${POSTGRES_IMAGE:-postgres:16-alpine}"
KEEP_DRILL_DB="${KEEP_DRILL_DB:-0}"
MIN_USERS="${MIN_USERS:-0}"

if [[ -z "$BACKUP_FILE" ]]; then
  echo "ERROR: BACKUP_FILE (.sql.gz) is required." >&2
  usage >&2
  exit 1
fi

if [[ -z "$CHECKSUM_FILE" ]]; then
  CHECKSUM_FILE="${BACKUP_FILE}.sha256"
fi

if [[ ! -f "$BACKUP_FILE" ]]; then
  echo "ERROR: backup file not found: $BACKUP_FILE" >&2
  exit 1
fi

if [[ ! -f "$CHECKSUM_FILE" ]]; then
  echo "ERROR: checksum file not found: $CHECKSUM_FILE" >&2
  exit 1
fi

if ! [[ "$DRILL_DB_NAME" =~ ^[a-zA-Z_][a-zA-Z0-9_]*$ ]]; then
  echo "ERROR: invalid DRILL_DB_NAME '$DRILL_DB_NAME' (must be a valid SQL identifier)." >&2
  exit 1
fi

if ! [[ "$MIN_USERS" =~ ^[0-9]+$ ]]; then
  echo "ERROR: invalid MIN_USERS '$MIN_USERS' (must be a non-negative integer)." >&2
  exit 1
fi

if ! command -v gzip >/dev/null 2>&1; then
  echo "ERROR: required command 'gzip' not found in PATH." >&2
  exit 1
fi

sha256_file() {
  local target="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$target" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$target" | awk '{print tolower($1)}'
  else
    echo "ERROR: neither sha256sum nor shasum is installed." >&2
    exit 1
  fi
}

expected_sha="$(awk 'NF {print tolower($1); exit}' "$CHECKSUM_FILE")"
if ! [[ "$expected_sha" =~ ^[0-9a-f]{64}$ ]]; then
  echo "ERROR: invalid SHA-256 digest in $CHECKSUM_FILE: '$expected_sha'" >&2
  exit 1
fi

actual_sha="$(sha256_file "$BACKUP_FILE")"
if [[ "$expected_sha" != "$actual_sha" ]]; then
  echo "ERROR: SHA-256 checksum mismatch for $BACKUP_FILE" >&2
  echo "  expected: $expected_sha" >&2
  echo "  actual:   $actual_sha" >&2
  exit 1
fi
echo "CHECKSUM_VERIFIED sha256=$actual_sha"

gzip -t "$BACKUP_FILE"
echo "GZIP_INTEGRITY_OK file=$BACKUP_FILE"

rewrite_pg_db_url() {
  local raw_url="$1"
  local target_db="$2"
  python3 - "$raw_url" "$target_db" <<'PY'
import sys
from urllib.parse import urlparse, urlunparse

parsed = urlparse(sys.argv[1])
if not parsed.scheme.startswith("postgres"):
    raise SystemExit(f"Unsupported DATABASE_URL scheme: {parsed.scheme}")
print(urlunparse(parsed._replace(path=f"/{sys.argv[2]}")))
PY
}

rewrite_docker_host_url() {
  local raw_url="$1"
  python3 - "$raw_url" <<'PY'
import sys
from urllib.parse import urlsplit, urlunsplit

raw = sys.argv[1]
parts = urlsplit(raw)
host = parts.hostname or ""
if host not in ("127.0.0.1", "localhost"):
    print(raw)
    raise SystemExit(0)

userinfo = ""
if parts.username is not None:
    userinfo = parts.username
    if parts.password is not None:
        userinfo += f":{parts.password}"
    userinfo += "@"
port = f":{parts.port}" if parts.port is not None else ""
netloc = f"{userinfo}host.docker.internal{port}"
print(urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment)))
PY
}

assert_tables_exist() {
  local query_runner="$1"
  local missing=0
  for tbl in "${EXPECTED_TABLES[@]}"; do
    local found
    found="$("$query_runner" "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = 'public' AND table_name = '${tbl}';" | tr -d '[:space:]')"
    if [[ "$found" != "1" ]]; then
      echo "ERROR: missing expected restored table '$tbl' in drill database '$DRILL_DB_NAME'" >&2
      missing=1
    else
      echo "  [OK] table '$tbl' present"
    fi
  done
  if [[ "$missing" -ne 0 ]]; then
    exit 1
  fi
}

assert_row_and_fk_integrity() {
  local query_runner="$1"

  # 1. If schema_migrations table exists, assert at least 6 migrations (0001..0006) are recorded
  local has_mig_tbl
  has_mig_tbl="$("$query_runner" "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'schema_migrations';" | tr -d '[:space:]')"
  if [[ "$has_mig_tbl" == "1" ]]; then
    local mig_count
    mig_count="$("$query_runner" "SELECT COUNT(*) FROM schema_migrations;" | tr -d '[:space:]')"
    if ! [[ "$mig_count" =~ ^[0-9]+$ ]] || (( mig_count < 6 )); then
      echo "ERROR: schema_migrations has ${mig_count} applied migrations in '$DRILL_DB_NAME' (expected >= 6 for 0001..0006)" >&2
      exit 1
    fi
    echo "  [OK] schema_migrations count=${mig_count} (>= 6)"
  fi

  # 2. Row counts across core business & audit tables + optional MIN_USERS guard
  local count_tables=(
    users
    billing_orders
    membership_grants
    quota_topup_batches
    templates
    shared_projects
    admin_audit_logs
  )
  local users_count=0
  for tbl in "${count_tables[@]}"; do
    local cnt
    cnt="$("$query_runner" "SELECT COUNT(*) FROM ${tbl};" | tr -d '[:space:]')"
    if ! [[ "$cnt" =~ ^[0-9]+$ ]]; then
      echo "ERROR: failed to read row count for table '${tbl}' in '$DRILL_DB_NAME' (got '${cnt}')" >&2
      exit 1
    fi
    echo "  [ROW_COUNT] ${tbl}=${cnt}"
    if [[ "$tbl" == "users" ]]; then
      users_count="$cnt"
    fi
  done

  if (( users_count < MIN_USERS )); then
    echo "ERROR: restored 'users' row count (${users_count}) is below MIN_USERS (${MIN_USERS})" >&2
    exit 1
  fi

  # 3. Referential integrity (zero orphaned billing/entitlement rows referencing missing users)
  local orphan_orders orphan_grants orphan_batches
  orphan_orders="$("$query_runner" "SELECT COUNT(*) FROM billing_orders o LEFT JOIN users u ON o.user_id = u.id WHERE u.id IS NULL;" | tr -d '[:space:]')"
  orphan_grants="$("$query_runner" "SELECT COUNT(*) FROM membership_grants g LEFT JOIN users u ON g.user_id = u.id WHERE u.id IS NULL;" | tr -d '[:space:]')"
  orphan_batches="$("$query_runner" "SELECT COUNT(*) FROM quota_topup_batches b LEFT JOIN users u ON b.user_id = u.id WHERE u.id IS NULL;" | tr -d '[:space:]')"

  if [[ "$orphan_orders" != "0" || "$orphan_grants" != "0" || "$orphan_batches" != "0" ]]; then
    echo "ERROR: orphaned rows detected in '$DRILL_DB_NAME' (billing_orders=${orphan_orders}, membership_grants=${orphan_grants}, quota_topup_batches=${orphan_batches})" >&2
    exit 1
  fi
  echo "  [OK] FK integrity verified (orphaned billing_orders=0, membership_grants=0, quota_topup_batches=0, users=${users_count} >= MIN_USERS=${MIN_USERS})"
}

if [[ -n "$DATABASE_URL" ]]; then
  if ! command -v python3 >/dev/null 2>&1; then
    echo "ERROR: 'python3' is required to rewrite DATABASE_URL for DRILL_DB_NAME." >&2
    exit 1
  fi

  effective_db_url="$DATABASE_URL"
  if command -v psql >/dev/null 2>&1; then
    run_psql() {
      psql "$@"
    }
  elif command -v docker >/dev/null 2>&1; then
    if [[ "$(uname -s)" == "Darwin" ]]; then
      effective_db_url="$(rewrite_docker_host_url "$DATABASE_URL")"
      run_psql() {
        docker run --rm -i --add-host=host.docker.internal:host-gateway "$POSTGRES_IMAGE" psql "$@"
      }
    else
      run_psql() {
        docker run --rm -i --network host "$POSTGRES_IMAGE" psql "$@"
      }
    fi
  else
    echo "ERROR: DATABASE_URL was provided, but neither 'psql' nor 'docker' is installed." >&2
    exit 1
  fi

  admin_url="$(rewrite_pg_db_url "$effective_db_url" "postgres")"
  drill_url="$(rewrite_pg_db_url "$effective_db_url" "$DRILL_DB_NAME")"

  cleanup_existing_db() {
    if [[ "$KEEP_DRILL_DB" != "1" ]]; then
      run_psql "$admin_url" -v ON_ERROR_STOP=1 -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '${DRILL_DB_NAME}' AND pid <> pg_backend_pid();" </dev/null >/dev/null 2>&1 || true
      run_psql "$admin_url" -v ON_ERROR_STOP=1 -c "DROP DATABASE IF EXISTS \"${DRILL_DB_NAME}\";" </dev/null >/dev/null 2>&1 || true
    fi
  }
  trap cleanup_existing_db EXIT

  run_psql "$admin_url" -v ON_ERROR_STOP=1 -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '${DRILL_DB_NAME}' AND pid <> pg_backend_pid();" </dev/null >/dev/null
  run_psql "$admin_url" -v ON_ERROR_STOP=1 -c "DROP DATABASE IF EXISTS \"${DRILL_DB_NAME}\";" </dev/null
  run_psql "$admin_url" -v ON_ERROR_STOP=1 -c "CREATE DATABASE \"${DRILL_DB_NAME}\";" </dev/null

  echo "Restoring archive into existing PostgreSQL server drill DB '$DRILL_DB_NAME'..."
  gzip -dc "$BACKUP_FILE" | run_psql "$drill_url" -v ON_ERROR_STOP=1 >/dev/null

  run_drill_sql() {
    run_psql "$drill_url" -t -A -v ON_ERROR_STOP=1 -c "$1" </dev/null
  }
  assert_tables_exist run_drill_sql
  assert_row_and_fk_integrity run_drill_sql
else
  if ! command -v docker >/dev/null 2>&1; then
    echo "ERROR: neither DATABASE_URL (with psql) nor docker is available for restore drill." >&2
    exit 1
  fi

  container_id=""
  cleanup_container() {
    if [[ -n "$container_id" ]]; then
      docker rm -f "$container_id" >/dev/null 2>&1 || true
    fi
  }
  trap cleanup_container EXIT

  echo "Spinning up ephemeral PostgreSQL ($POSTGRES_IMAGE) container for drill DB '$DRILL_DB_NAME'..."
  container_id="$(docker run -d --rm \
    -e POSTGRES_HOST_AUTH_METHOD=trust \
    -e POSTGRES_DB="$DRILL_DB_NAME" \
    "$POSTGRES_IMAGE")"

  ready=0
  for _ in $(seq 1 30); do
    if docker exec "$container_id" pg_isready -U postgres -d "$DRILL_DB_NAME" >/dev/null 2>&1; then
      ready=1
      break
    fi
    sleep 1
  done
  if [[ "$ready" -ne 1 ]]; then
    echo "ERROR: ephemeral PostgreSQL container failed to become ready within 30s." >&2
    exit 1
  fi

  echo "Restoring archive into container drill DB '$DRILL_DB_NAME'..."
  gzip -dc "$BACKUP_FILE" | docker exec -i "$container_id" psql -U postgres -d "$DRILL_DB_NAME" -v ON_ERROR_STOP=1 >/dev/null

  run_docker_sql() {
    docker exec "$container_id" psql -U postgres -d "$DRILL_DB_NAME" -t -A -v ON_ERROR_STOP=1 -c "$1"
  }
  assert_tables_exist run_docker_sql
  assert_row_and_fk_integrity run_docker_sql
fi

echo "RESTORE_DRILL_OK"
echo "RESTORE_DRILL_PASSED db=$DRILL_DB_NAME tables=${#EXPECTED_TABLES[@]}"

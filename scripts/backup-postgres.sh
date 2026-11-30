#!/usr/bin/env bash
# Automated PostgreSQL plain-SQL backup with gzip compression, SHA-256 checksum,
# and retention pruning for wpmmcc-cloud-api production databases.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage:
  DATABASE_URL=postgres://... BACKUP_DIR=/var/backups/wpmmcc [RETENTION_DAYS=14] scripts/backup-postgres.sh
  scripts/backup-postgres.sh <DATABASE_URL> <BACKUP_DIR> [RETENTION_DAYS]

Environment variables:
  DATABASE_URL     PostgreSQL connection string (required unless passed as $1)
  BACKUP_DIR       Destination directory for .sql.gz & .sha256 files (required unless passed as $2)
  RETENTION_DAYS   Prune backup artifacts older than N days (default: 14)
  POSTGRES_IMAGE   Docker image for pg_dump fallback if host pg_dump is missing (default: postgres:16-alpine)
EOF
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  usage
  exit 0
fi

DATABASE_URL="${DATABASE_URL:-${1:-}}"
BACKUP_DIR="${BACKUP_DIR:-${2:-}}"
RETENTION_DAYS="${RETENTION_DAYS:-${3:-14}}"
POSTGRES_IMAGE="${POSTGRES_IMAGE:-postgres:16-alpine}"

if [[ -z "$DATABASE_URL" ]]; then
  echo "ERROR: DATABASE_URL is required." >&2
  usage >&2
  exit 1
fi

if [[ -z "$BACKUP_DIR" ]]; then
  echo "ERROR: BACKUP_DIR is required." >&2
  usage >&2
  exit 1
fi

if ! [[ "$RETENTION_DAYS" =~ ^[0-9]+$ ]]; then
  echo "ERROR: RETENTION_DAYS must be a non-negative integer, got '$RETENTION_DAYS'." >&2
  exit 1
fi

for cmd in gzip find; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command '$cmd' not found in PATH." >&2
    exit 1
  fi
done

USE_DOCKER_PG_DUMP=0
if ! command -v pg_dump >/dev/null 2>&1; then
  if command -v docker >/dev/null 2>&1; then
    USE_DOCKER_PG_DUMP=1
  else
    echo "ERROR: required command 'pg_dump' not found in PATH (and 'docker' fallback is unavailable)." >&2
    exit 1
  fi
else
  # Ubuntu 22.04 ships pg_dump 14.x by default, which aborts against PostgreSQL 16 servers.
  # Automatically fall back to the postgres:16-alpine Docker image when host pg_dump < 16.
  pg_dump_major="$(pg_dump --version 2>/dev/null | sed -nE 's/.* ([0-9]+)\.[0-9]+.*/\1/p' | head -n 1 || true)"
  if [[ -n "$pg_dump_major" && "$pg_dump_major" -lt 16 ]] && command -v docker >/dev/null 2>&1; then
    USE_DOCKER_PG_DUMP=1
  fi
fi

rewrite_docker_host_url() {
  local raw_url="$1"
  if command -v python3 >/dev/null 2>&1; then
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
  else
    printf '%s' "$raw_url" | sed -E 's#(@|//)(127\.0\.0\.1|localhost)(:|/|\?|$)#\1host.docker.internal\3#g'
  fi
}

run_pg_dump() {
  if [[ "$USE_DOCKER_PG_DUMP" -eq 0 ]]; then
    pg_dump --format=plain --no-owner --no-privileges "$DATABASE_URL"
  elif [[ "$(uname -s)" == "Darwin" ]]; then
    local docker_db_url
    docker_db_url="$(rewrite_docker_host_url "$DATABASE_URL")"
    docker run --rm -i --add-host=host.docker.internal:host-gateway \
      "$POSTGRES_IMAGE" \
      pg_dump --format=plain --no-owner --no-privileges "$docker_db_url" </dev/null
  else
    docker run --rm -i --network host \
      "$POSTGRES_IMAGE" \
      pg_dump --format=plain --no-owner --no-privileges "$DATABASE_URL" </dev/null
  fi
}

sha256_file() {
  local target="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$target" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$target" | awk '{print $1}'
  else
    echo "ERROR: neither sha256sum nor shasum is installed." >&2
    exit 1
  fi
}

mask_url() {
  printf '%s' "$1" | sed -E 's#(postgres(ql)?://[^:/@]+:)[^@]+(@)#\1***\3#'
}

umask 077
mkdir -p "$BACKUP_DIR"

timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
backup_name="wpmmcc-pg-${timestamp}.sql.gz"
backup_path="${BACKUP_DIR%/}/${backup_name}"
checksum_path="${backup_path}.sha256"

tmp_gz="$(mktemp "${BACKUP_DIR%/}/.tmp-${backup_name}.XXXXXX")"
tmp_sha="$(mktemp "${BACKUP_DIR%/}/.tmp-${backup_name}.sha256.XXXXXX")"

cleanup() {
  rm -f "$tmp_gz" "$tmp_sha"
}
trap cleanup EXIT

echo "Starting PostgreSQL backup from $(mask_url "$DATABASE_URL") -> $backup_path"
run_pg_dump | gzip -9 > "$tmp_gz"

if [[ ! -s "$tmp_gz" ]]; then
  echo "ERROR: generated backup archive is empty." >&2
  exit 1
fi

gzip -t "$tmp_gz"
digest="$(sha256_file "$tmp_gz")"
printf '%s  %s\n' "$digest" "$backup_name" > "$tmp_sha"

mv "$tmp_gz" "$backup_path"
mv "$tmp_sha" "$checksum_path"

pruned_count="$(find "$BACKUP_DIR" -maxdepth 1 -type f \( -name 'wpmmcc-pg-*.sql.gz' -o -name 'wpmmcc-pg-*.sql.gz.sha256' \) -mtime +"$RETENTION_DAYS" -print -delete | wc -l | tr -d ' ')"

echo "BACKUP_OK"
echo "BACKUP_FILE=$backup_path"
echo "CHECKSUM_FILE=$checksum_path"
echo "SHA256=$digest"
echo "PRUNED_FILES=$pruned_count (retention=${RETENTION_DAYS}d)"

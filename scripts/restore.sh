#!/bin/sh
# Restore a backup created by scripts/backup.sh. REPLACES the current database content.
#
#   ./scripts/restore.sh <file.dump>          standalone stack; stops web + worker, restores, starts them
#   DB_CONTAINER=<name> ./scripts/restore.sh <file.dump>
#                                             other setups (Coolify): stop the application first yourself
#
# Options: --yes  skip the confirmation prompt
# Settings: COMPOSE_FILE and DB_CONTAINER as in backup.sh; BACKUP_DIR for the safety backup.
#
# Before anything is changed a safety backup of the current database is taken (backup.sh).
# After the restore, web starts with `prestart`, which migrates an older dump to the current schema.
# A dump made by a NEWER version than the running code cannot be used: update the code first.
set -eu

cd "$(dirname "$0")/.."
# Compose files: $COMPOSE_FILE, else COMPOSE_FILE from .env (e.g. the HTTPS overlay), else the standalone overlay.
env_compose="$(sed -n 's/^COMPOSE_FILE=//p' .env 2>/dev/null | tail -n 1 | tr -d "\"'\r")"
export COMPOSE_FILE="${COMPOSE_FILE:-${env_compose:-docker-compose.yml:docker-compose.standalone.yml}}"

yes=0
file=""
for arg in "$@"; do
  case "$arg" in
    --yes) yes=1 ;;
    -*) echo "unknown option: $arg" >&2; exit 2 ;;
    *) file="$arg" ;;
  esac
done
if [ -z "$file" ] || [ ! -f "$file" ]; then
  echo "usage: $0 [--yes] <backup.dump>" >&2
  exit 2
fi

db_exec() {
  if [ -n "${DB_CONTAINER:-}" ]; then
    docker exec -i "$DB_CONTAINER" "$@"
  else
    docker compose exec -T db "$@"
  fi
}

if [ -f "$file.sha256" ]; then
  (cd "$(dirname "$file")" && sha256sum -c --quiet "$(basename "$file").sha256") || {
    echo "restore: checksum mismatch — the file is damaged" >&2
    exit 1
  }
fi
db_exec pg_restore --list <"$file" >/dev/null || {
  echo "restore: $file is not a readable pg_dump archive" >&2
  exit 1
}

if [ "$yes" -ne 1 ]; then
  printf 'This replaces ALL data in the portal database with %s.\nType "restore" to continue: ' "$file"
  read -r answer
  [ "$answer" = "restore" ] || { echo "aborted"; exit 1; }
fi

echo "restore: taking a safety backup of the current database first"
./scripts/backup.sh

if [ -z "${DB_CONTAINER:-}" ]; then
  docker compose stop web worker
else
  echo "restore: DB_CONTAINER is set — make sure web and worker are stopped (Coolify: stop the resource's app services)."
fi

# Recreate the database empty, then load the dump. --exit-on-error: a broken restore stops instead of
# leaving a half-filled database behind silently.
db_exec sh -c 'psql -v ON_ERROR_STOP=1 --quiet --username="$POSTGRES_USER" --dbname=postgres \
  -c "DROP DATABASE IF EXISTS \"$POSTGRES_DB\" WITH (FORCE)" \
  -c "CREATE DATABASE \"$POSTGRES_DB\" OWNER \"$POSTGRES_USER\""'
db_exec sh -c 'exec pg_restore --username="$POSTGRES_USER" --dbname="$POSTGRES_DB" --no-owner --exit-on-error' <"$file"
echo "restore: database restored from $file"

if [ -z "${DB_CONTAINER:-}" ]; then
  docker compose up -d web worker
  echo "restore: web and worker started (migrations run automatically)"
else
  echo "restore: start the application again (migrations run automatically)"
fi

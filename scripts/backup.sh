#!/bin/sh
# Create a compressed PostgreSQL backup (pg_dump custom format) of the portal database.
#
#   ./scripts/backup.sh                 standalone stack (docker-compose.yml + docker-compose.standalone.yml)
#   DB_CONTAINER=<name> ./scripts/backup.sh   any other setup, e.g. Coolify (see docs/backup-restore.md)
#
# Settings (environment variables):
#   BACKUP_DIR   where dumps are written      default: $HOME/news-portal-backups (outside the repository)
#   KEEP_DAYS    delete dumps older than this default: 14   (0 = keep everything)
#   DB_CONTAINER run pg_dump in this container instead of the compose service `db`
#   COMPOSE_FILE compose files (colon separated)  default: COMPOSE_FILE in .env, else
#                docker-compose.yml:docker-compose.standalone.yml
#
# The dump is written to a temporary file, checked with pg_restore --list and only then renamed, so a
# failed or partial backup never looks like a good one. Exit code is non-zero on any failure (for cron).
set -eu

cd "$(dirname "$0")/.."
BACKUP_DIR="${BACKUP_DIR:-$HOME/news-portal-backups}"
KEEP_DAYS="${KEEP_DAYS:-14}"
# Compose files: $COMPOSE_FILE, else COMPOSE_FILE from .env (e.g. the HTTPS overlay), else the standalone overlay.
env_compose="$(sed -n 's/^COMPOSE_FILE=//p' .env 2>/dev/null | tail -n 1 | tr -d "\"'\r")"
export COMPOSE_FILE="${COMPOSE_FILE:-${env_compose:-docker-compose.yml:docker-compose.standalone.yml}}"

# Run a command inside the database container; stdin is passed through.
db_exec() {
  if [ -n "${DB_CONTAINER:-}" ]; then
    docker exec -i "$DB_CONTAINER" "$@"
  else
    docker compose exec -T db "$@"
  fi
}

umask 077
mkdir -p "$BACKUP_DIR"
stamp="$(date +%Y%m%d-%H%M%S)"
final="$BACKUP_DIR/news-portal-$stamp.dump"
tmp="$final.partial"
trap 'rm -f "$tmp"' EXIT

# The postgres image allows local (socket) connections inside the container without a password;
# user and database name come from the container's own environment.
db_exec sh -c 'exec pg_dump --username="$POSTGRES_USER" --dbname="$POSTGRES_DB" --format=custom --compress=6 --no-owner' >"$tmp"

if ! db_exec pg_restore --list <"$tmp" >/dev/null; then
  echo "backup: the dump could not be read back — not keeping it" >&2
  exit 1
fi
mv "$tmp" "$final"
trap - EXIT
(cd "$BACKUP_DIR" && sha256sum "$(basename "$final")" >"$(basename "$final").sha256")
echo "backup: wrote $final ($(du -h "$final" | cut -f1))"

# Tell the portal (Settings + dashboard show the age; the digest warns when backups stop).
# Values are generated here (file name from the timestamp, size from wc) — no user input in the SQL.
size="$(wc -c <"$final" | tr -d ' ')"
if ! db_exec sh -c 'exec psql --username="$POSTGRES_USER" --dbname="$POSTGRES_DB" -v ON_ERROR_STOP=1 -q' >/dev/null <<SQL
INSERT INTO app_settings (key, value, updated_at)
VALUES ('backup.last', jsonb_build_object('at', now(), 'file', 'news-portal-$stamp.dump', 'size', $size), now())
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now();
SQL
then
  echo "backup: warning — the backup is fine, but it could not be recorded in the portal" >&2
fi

if [ "$KEEP_DAYS" -gt 0 ]; then
  find "$BACKUP_DIR" -maxdepth 1 -type f \( -name 'news-portal-*.dump' -o -name 'news-portal-*.dump.sha256' \) \
    -mtime +"$KEEP_DAYS" -print -delete | sed 's/^/backup: removed old /'
fi

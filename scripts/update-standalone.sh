#!/bin/sh
# Pull the latest main and redeploy the standalone (non-Coolify) stack.
# Run from the repository directory on the VM:  ./scripts/update-standalone.sh
# --no-pull: redeploy the checked-out commit without fetching (used by scripts/self-update.sh).
# The database volume `pgdata` is kept; migrations run automatically when web starts.
#
# Compose files: COMPOSE_FILE from .env when set — e.g. HTTPS with Caddy:
#   COMPOSE_FILE=docker-compose.yml:docker-compose.https.yml     (see docs/https-standalone.md)
# otherwise plain HTTP on port 8000 (docker-compose.standalone.yml).
set -eu

cd "$(dirname "$0")/.."
env_compose="$(sed -n 's/^COMPOSE_FILE=//p' .env 2>/dev/null | tail -n 1 | tr -d "\"'\r")"
export COMPOSE_FILE="${COMPOSE_FILE:-${env_compose:-docker-compose.yml:docker-compose.standalone.yml}}"
echo "update: using $COMPOSE_FILE"
if [ "${1:-}" != "--no-pull" ]; then
  git fetch --quiet origin main
  git merge --ff-only origin/main
fi
docker compose up -d --build --remove-orphans
docker image prune -f >/dev/null
docker compose ps

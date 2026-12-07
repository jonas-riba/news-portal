#!/bin/sh
# Pull the latest main and redeploy the standalone (non-Coolify) stack.
# Run from the repository directory on the VM:  ./scripts/update-standalone.sh
# The database volume `pgdata` is kept; migrations run automatically when web starts.
set -eu

cd "$(dirname "$0")/.."
git fetch --quiet origin main
git merge --ff-only origin/main
docker compose -f docker-compose.yml -f docker-compose.standalone.yml up -d --build --remove-orphans
docker image prune -f >/dev/null
docker compose -f docker-compose.yml -f docker-compose.standalone.yml ps

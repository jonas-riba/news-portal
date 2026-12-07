#!/bin/sh
# Web container entrypoint: migrate (advisory-locked, no-op when already at head),
# create the first admin if no user exists, then replace this shell with uvicorn
# so it receives SIGTERM directly for a graceful shutdown.
set -eu

python -m app.cli prestart

exec uvicorn app.main:create_app --factory \
  --host 0.0.0.0 \
  --port "${PORT:-8000}" \
  --workers "${WEB_CONCURRENCY:-2}" \
  --proxy-headers \
  --forwarded-allow-ips "${FORWARDED_ALLOW_IPS:-*}" \
  --no-server-header \
  --timeout-graceful-shutdown 15

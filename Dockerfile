# syntax=docker/dockerfile:1.7
# One image, two roles: `web` (default command) and `worker` (python -m app.worker).

# ---- 1. Frontend build ------------------------------------------------------------------
FROM node:22-alpine AS frontend
WORKDIR /src
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# ---- 2. Python dependencies (hash-locked) ----------------------------------------------
FROM python:3.12-slim AS python-deps
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN python -m venv /opt/venv
COPY backend/requirements.lock /tmp/requirements.lock
RUN /opt/venv/bin/pip install --require-hashes --no-deps -r /tmp/requirements.lock

# ---- 3. Runtime ----------------------------------------------------------------------------
FROM python:3.12-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH=/opt/venv/bin:$PATH \
    PYTHONPATH=/app/backend \
    STATIC_DIR=/app/frontend_dist

RUN groupadd --system --gid 10001 app \
 && useradd --system --uid 10001 --gid app --home-dir /app --shell /usr/sbin/nologin app

COPY --from=python-deps /opt/venv /opt/venv
WORKDIR /app/backend
COPY backend/app ./app
COPY backend/alembic ./alembic
COPY backend/alembic.ini ./alembic.ini
COPY config /app/config
COPY --from=frontend /src/dist /app/frontend_dist
COPY --chmod=0755 scripts/start-web.sh /usr/local/bin/start-web

USER app
EXPOSE 8000

# Web liveness by default; the worker service overrides the healthcheck in docker-compose.yml.
HEALTHCHECK --interval=15s --timeout=5s --start-period=60s --retries=5 \
  CMD ["python", "-c", "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/health/ready', timeout=4).status == 200 else 1)"]

CMD ["start-web"]

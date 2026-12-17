# Microsoft Intelligence Portal

Self-hosted web application that collects, categorises, summarises and displays Microsoft technology
news and security vulnerabilities for an IT administrator managing Microsoft 365, Intune, Windows
endpoints and Teams Phone. Runs as a Docker Compose stack, deployed by Coolify from this private
repository.

> **Status: M1–M14 complete** — authentication, dashboard with a **Needs attention** list, global search
> (Ctrl K), CSV export, Microsoft news (8 Microsoft sources plus 6 community and security sites filtered to
> Microsoft topics; categorised and deduplicated), vulnerabilities from MSRC, NVD and CISA KEV with change history, an editable
> product inventory with confirmed / potential / unconfirmed matching, a **Cyberattacks** overview
> (verified breaches from Have I Been Pwned, ransomware leak-site claims from ransomware.live, incident
> reports from international and German-language security newsrooms), collection runs at 06:00, 12:00 and 17:00 with catch-up, manual runs and collection
> history, **triage** of matched CVEs (patched / not affected / risk accepted, reopened automatically when
> they escalate), a **digest to Microsoft Teams or email** after each run, **EPSS** exploit-prediction
> scores, **remediation due dates**, a **Patch Tuesday** view per Microsoft release, suggested deployed
> versions per product, backup monitoring, optional data retention and an optional **Microsoft 365 tenant**
> connection (Service health, Message center, versions from Intune, Defender exposure —
> [`docs/microsoft-tenant.md`](docs/microsoft-tenant.md)), **Trends** charts, a printable **weekly report**
> with a scheduled weekly summary, shared **saved views** and optional **AI summaries** of important news
> ([`docs/ai-summaries.md`](docs/ai-summaries.md)), with a time-frame filter (presets or custom range) on all
> list pages, Trends and the report, a **priority view**, **owner and ticket** per CVE, cyberattack
> duplicates merged across sources, an outside **health check** (`scripts/healthcheck.sh`), *kept current*
> products, a Patch Tuesday **rollout checklist**, source health with advice, a **Service Status** page
> (Microsoft, NinjaOne, Huntress, Printix, Bitwarden — public status pages, portal-measured uptime) and, on a
> standalone VM, **updates from the web interface** (Settings → Updates). See [`docs/implementation-plan.md`](docs/implementation-plan.md) for what is still open.

**Start here:** [`docs/setup-guide.md`](docs/setup-guide.md) — the complete setup and operations guide
(installation, every configuration variable, first steps, daily use, updates, backups, troubleshooting).
For everyday users: the short [`docs/user-manual.md`](docs/user-manual.md).

## Stack

| Layer | Technology |
| --- | --- |
| Backend | Python 3.12, FastAPI, SQLAlchemy 2, Alembic, Pydantic, APScheduler |
| Frontend | React, TypeScript, Vite, Tailwind CSS, Radix UI (shadcn/ui-style components) |
| Database | PostgreSQL 17 |
| Deployment | Docker multi-stage image, Docker Compose (`web`, `worker`, `db`), Coolify |

Architecture and the reasons behind each decision: [`docs/architecture.md`](docs/architecture.md).

## Repository layout

```
docker-compose.yml   production stack (Coolify)          Dockerfile      one image for web + worker
.env.example         variables for local runs             scripts/        start, update, backup & restore scripts
backend/             FastAPI app, Alembic, tests          frontend/       React app
config/              non-secret seed data                  docs/           architecture, plan, deployment
```

## Production deployment

Follow [`docs/deployment-coolify.md`](docs/deployment-coolify.md): connect the GitHub App, create a
Docker Compose resource on branch `main`, set `POSTGRES_PASSWORD`, assign `https://<domain>:8000` to the `web` service, deploy. Every push to
`main` redeploys; the database volume is kept.

Without Coolify (e.g. directly on a Proxmox VM): see [`docs/deployment-standalone.md`](docs/deployment-standalone.md),
and [`docs/https-standalone.md`](docs/https-standalone.md) for HTTPS with Caddy.
To deploy new commits from the web interface: `sudo ./scripts/install-updater.sh` once (same doc).

## Local development

Requirements: Python 3.12, Node.js 22+, and a PostgreSQL 15+ server for running the app (the test
suite starts its own temporary PostgreSQL).

```bash
# Backend
python -m venv .venv && . .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -e "backend[dev]"
cd backend
export APP_ENV=development \
       DATABASE_URL=postgresql://user:pass@localhost:5432/intel \
       POSTGRES_PASSWORD=unused
python -m app.cli prestart                                # migrate + seed sources and products
uvicorn app.main:create_app --factory --reload --port 8000
python -m app.worker                                      # second terminal: the worker

# Frontend (second terminal) — proxies /api to :8000
cd frontend && npm ci && npm run dev                      # http://localhost:5173
```

In development, API docs are available at `/api/docs` (disabled in production).

### Running the whole stack with Docker

```bash
cp .env.example .env      # fill in the values
docker compose up --build
```

No service publishes a host port. For a quick local look, create a `docker-compose.override.yml`
(git-ignored) that adds `ports: ["8000:8000"]` to `web`, then open http://localhost:8000.

## Tests

```bash
cd backend && pytest          # starts a throw-away PostgreSQL automatically (pgserver)
ruff check . && ruff format --check .
cd ../frontend && npm test && npm run typecheck
```

Set `TEST_DATABASE_URL` to run the backend tests against an existing PostgreSQL instead.

## Dependency updates

```bash
cd backend
uv pip compile pyproject.toml --universal --python-version 3.12 --generate-hashes --no-header -o requirements.lock
```

The image installs only from `requirements.lock` (with hashes) and `package-lock.json`.

## Security notes

- No secrets in the repository; production values live in Coolify's environment variables.
- No sign-in and no user accounts: access is controlled in front of the portal (Coolify's proxy with
  its own authentication, or NetBird — see [`docs/no-sign-in.md`](docs/no-sign-in.md)). Changes require
  the `X-Portal-Request` header and a same-origin request, so other websites cannot make them.
- Only the `web` service is reachable, through Coolify's HTTPS proxy. The database has no published port.

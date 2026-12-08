# Implementation plan

## Status

| Milestone | Status |
| --- | --- |
| M1 Foundation | ✅ done |
| M2 Dashboard & navigation | ✅ done — vulnerability widgets show "available from M5" until M5 |
| M3 News collectors | ✅ done — RSS + Learn "What's new" collectors, all 5 initial sources verified live |
| M4 Categorisation, summaries, dedup | ✅ done |
| M5 Vulnerability sources | ✅ done — MSRC CVRF, NVD API 2.0 (per CPE, incremental), CISA KEV, merge per CVE, change history |
| M6 Inventory & matching | ✅ done — editable inventory (15 seeded products), confirmed / potential / unconfirmed with reasons, Security page |
| M7 Scheduler & history | ✅ done — daily 06:00 Europe/Zurich run (news + vulnerabilities + matching), manual queue, no-overlap lock, interrupted-run recovery, one catch-up run after a missed schedule, history UI |
| Extra: Cyberattacks | ✅ done — HIBP breaches (verified), ransomware.live claims (marked unverified), 5 security newsrooms filtered to incident reports; filters incl. DACH, dashboard card |
| M8 Deployment & backups | ✅ done — Coolify + standalone guides; `scripts/backup.sh` / `restore.sh` (verified dumps, checksums, retention, safety backup before restore), cron + off-site docs; restore round-trip tested |
| M9 Hardening | open |

Each milestone ends with: automated tests green, Docker image builds, migrations upgrade/downgrade cleanly, application starts, documentation updated, and a written summary of completed and remaining work. Nothing is presented as done that is not.

| # | Milestone | Scope | Done when |
| --- | --- | --- | --- |
| **M1** | Foundation | Repository structure, settings, JSON logging, PostgreSQL + SQLAlchemy + Alembic, M1 schema, authentication (login, logout, sessions, CSRF, throttling, password change, admin bootstrap), health endpoints, worker process with leader election and heartbeat (no jobs yet), multi-stage Dockerfile, `docker-compose.yml`, `.env.example`, frontend skeleton with login and system-status page, tests | Tests pass against real PostgreSQL; image builds; `docker compose up` starts all three services healthy |
| **M2** | Dashboard & navigation | App shell with the seven navigation sections, dashboard widgets (fed by real endpoints as data arrives), settings page, responsive layout | Navigation works on desktop and mobile; widgets show real (possibly empty) data |
| **M3** | News collectors | Source registry (DB + `config/sources.yaml` seed), RSS/Atom collector, HTML collector for Learn "What's new" pages, conditional GET (ETag/Last-Modified), timeouts, retry/backoff, rate limiting; News page with search and filters, read/unread, bookmarks | Every initial source verified and collected; News page usable |
| **M4** | Categorisation, summaries, dedup | Canonical URLs, normalised-title dedup, product categorisation with confidence (uncertain ≠ discarded), relevance score and importance, extractive summaries | Duplicates avoided; categories tested against real samples |
| **M5** | Vulnerability sources | MSRC CVRF API, NVD CVE API 2.0 (incremental by lastModified, rate limits, optional API key), CISA KEV; merge per CVE; change history | Vulnerabilities from all three sources stored with history |
| **M6** | Inventory & matching | Product CRUD UI and API (aliases, CPE patterns, vendors, version ranges, MSRC names), matching engine (confirmed / potential / unconfirmed with reasons), KEV highlighting, Security page | Matching tested with real NVD/MSRC records |
| **M7** | Scheduler & history | Daily 06:00 Europe/Zurich job, workflow steps 1–10, no overlap, catch-up after downtime, manual trigger via DB queue, collection history UI with errors | Scheduled, manual and catch-up runs tested |
| **M8** | Deployment & backups | Coolify GitHub App setup guide, env configuration, domain, auto-deploy, rollback; `scripts/backup.sh` / `restore.sh` and backup scheduling docs | Deployed from GitHub via Coolify; restore tested |
| **M9** | Hardening | Security review, dependency audit, load/edge-case testing, final documentation | Acceptance criteria 1–17 verified |

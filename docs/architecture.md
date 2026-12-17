# Architecture — Microsoft Intelligence Portal

This document records the architecture and the reasoning behind the important decisions. It is the reference for every milestone; update it when a decision changes.

## 1. Overview

A **modular monolith**: one Python code base (`backend/app`) with clear internal modules, packaged into **one Docker image** that runs in two roles, plus PostgreSQL.

```
                 Internet (HTTPS)
                        │
              ┌─────────▼─────────┐
              │  Coolify proxy     │  TLS termination, domain routing (Traefik/Caddy, managed by Coolify)
              └─────────┬─────────┘
                        │ http://web:8000   (only service with a domain)
┌───────────────────────┼──────────────────────────────────────────────┐
│ compose network       │                                              │
│              ┌────────▼────────┐          ┌──────────────────┐       │
│              │ web             │          │ worker           │       │
│              │ FastAPI + SPA   │          │ APScheduler      │       │
│              │ auth, API       │          │ collectors       │       │
│              │ runs migrations │          │ (same image)     │       │
│              └────────┬────────┘          └────────┬─────────┘       │
│                       │      SQL (db:5432)         │                 │
│                       └───────────┬────────────────┘                 │
│                          ┌────────▼────────┐                         │
│                          │ db (PostgreSQL) │── named volume pgdata   │
│                          └─────────────────┘                         │
└──────────────────────────────────────────────────────────────────────┘
```

| Service | Role | Network exposure |
| --- | --- | --- |
| `web` | FastAPI API, authentication, serves the compiled React app, `/api/health/*` | Internal port 8000; Coolify assigns the public domain to this service only |
| `worker` | Scheduler and all collection work (news, MSRC, NVD, CISA, matching) | None |
| `db` | PostgreSQL 17 | None (no `ports:`), reachable as `db:5432` inside the compose network only |

## 2. Key decisions

### D1 — Modular monolith, one image, two roles
Web and worker share one image (`Dockerfile`, multi-stage: Node builds the frontend → Python dependencies are installed into a virtualenv → slim runtime). Only the start command differs. Benefits: identical code and dependency versions in both roles, one build per deployment, no inter-service API to maintain. The worker talks to the web app only through the database.

### D2 — The database is the coordination point (no Redis/queue)
- **Manual collection** from the UI inserts a `collection_runs` row with status `queued`; the worker polls for queued runs. The web process never runs collectors itself, so a slow collection can never block the UI or be duplicated by multiple web workers.
- **Single scheduler**: the worker takes a PostgreSQL *session-level advisory lock* (`pg_try_advisory_lock`) before starting APScheduler. A second worker (accidental scale-up, overlap during a redeploy) stays in standby until the lock is free. The scheduler therefore runs exactly once regardless of how many web or worker processes exist. The web process never imports the scheduler.
- **No overlapping runs**: APScheduler `max_instances=1` + `coalesce=True`, and in addition each run claims a run-level advisory lock, which also serialises manual runs.
- **Recovery after restarts**: on start-up the leader marks runs left in `running` with a stale heartbeat as `interrupted`, and performs a catch-up run if today's 06:00 run was missed (configurable grace period). APScheduler uses an in-memory job store; the durable state lives in `collection_runs`, which keeps recovery logic explicit and testable.

Redis/Celery would add a service and failure mode without benefit at this scale (three runs a day, occasional manual runs).

### D3 — Migrations: explicit Alembic step, advisory-locked, before the web server starts
The requirement asks for exactly three services *and* migrations that are separate from normal application start-up and run once per deployment. Design:

- Migrations are never run by the FastAPI app itself (no `create_all`, nothing in the app lifespan).
- The web container's start script runs `python -m app.cli prestart` (Alembic `upgrade head` under a PostgreSQL advisory lock, then seeding sources and products) **before** `exec`-ing the web server. On a deployment this happens once; on a plain restart it is a no-op because the schema is already at `head`. The lock makes concurrent invocations safe.
- If the migration fails, the web container exits, stays unhealthy, and Coolify reports a failed deployment instead of running new code against an old schema.
- The worker `depends_on` web being **healthy**, so it starts only after migrations finished.

*Alternative considered:* a fourth one-shot `migrate` service (`restart: "no"`, marked `exclude_from_hc: true` for Coolify). It is equally valid and Coolify documents it, but it contradicts the three-service requirement. Switching later only requires moving the `prestart` call into such a service.

**Migration rules** (because Coolify recreates containers, there is a short window where old code runs against the new schema): additive changes first (new nullable columns/tables), backfill, switch code, remove old columns in a later release ("expand → contract"). Every migration must have a working `downgrade`; the test suite runs upgrade → downgrade → upgrade.

### D4 — Synchronous SQLAlchemy 2.0 + psycopg 3
FastAPI runs sync endpoints in a thread pool; the workload (a team UI with few users, a batch worker) does not need async. Sync code is simpler to test and lets the worker and web share all data-access code. Driver: `psycopg` 3 (binary wheels).

### D5 — No sign-in: access control in front, cross-site guard inside
- The portal has **no user accounts, sessions or roles** (removed in migration `2f6b8e4c1d93`). Who may use it is decided by the proxy in front of it — NetBird, a VPN or an authenticating reverse proxy — and by binding the web port (`WEB_BIND`) so it cannot be reached past that proxy ([no-sign-in.md](no-sign-in.md)).
- Read marks, bookmarks (`article_state`) and saved views are shared. "Changed by" columns were dropped; the CVE history still records what changed when.
- "Your name" is a per-browser value (localStorage) used for *Me* / *My items* / *assigned to you*; it is sent as a query parameter (`?me=`, `owner=`) and never stored server-side.
- **Cross-site guard** (`app/api/deps.py`, `CrossSiteGuard` middleware): every unsafe request to `/api/` must carry `X-Portal-Request: 1` (a custom header forces a CORS pre-flight, which the portal never answers, and HTML forms cannot set headers), `Sec-Fetch-Site` — when the browser sends it — must be `same-origin` or `none`, and an `Origin` must match the host. Stateless: no cookie, token or secret.
- HSTS is sent only on HTTPS requests.

### D6 — Behind Coolify's proxy
Coolify terminates TLS. Uvicorn runs with `--proxy-headers` and trusts forwarded headers, so the app sees the real scheme and client IP. Only the Coolify proxy can reach `web` (no published host port), which is what makes trusting forwarded headers acceptable. No reverse proxy is shipped in the stack.

### D7 — Frontend served by the backend
The React app is built at image build time and served by FastAPI as static files with an SPA fallback (`/api/*` is never shadowed). One origin means no CORS configuration. Development uses the Vite dev server with a proxy to the API.

UI components follow the **shadcn/ui** approach (Radix UI primitives + Tailwind CSS, components owned in `frontend/src/components/ui`): accessible, themable, no runtime CSS-in-JS, and no lock-in to a heavy component framework.

### D8 — Configuration and secrets
All configuration via environment variables (validated by `pydantic-settings` at start-up — a missing secret fails fast). `docker-compose.yml` references variables; required ones use `${VAR:?}`, which Coolify enforces before deploying. Nothing secret is committed; `.env.example` contains placeholders for local development only. Database credentials are passed as separate variables (not a URL) so passwords with special characters need no URL-encoding.

### D9 — Observability
Structured JSON logs to stdout (collected by Docker/Coolify), one event per line with `ts`, `level`, `logger`, `msg` and context fields (`run_id`, `source`, `step`). `GET /api/health/live` (process up) and `GET /api/health/ready` (database reachable) for container healthchecks; the worker publishes a heartbeat row and a heartbeat file used by its own healthcheck.

### D10 — Reproducible builds
Python dependencies are declared in `backend/pyproject.toml` and locked with hashes in `backend/requirements.lock` (`uv pip compile --universal --generate-hashes`); the image installs with `--require-hashes`. The frontend uses `package-lock.json` with `npm ci`. Base images are pinned to a major/minor tag (`python:3.12-slim`, `node:22-alpine`, `postgres:17-alpine`).

PostgreSQL is pinned to **17**: a major-version upgrade requires a dump/restore and must never happen implicitly through a tag change.

### D11 — Vulnerability sources and matching
- **MSRC** (CVRF API v3): only documents first released within `MSRC_MONTHS` (default 3) are read, and
  each only when its `CurrentReleaseDate` changed — Microsoft re-publishes old documents constantly.
  CVEs that affect only Azure Linux / CBL-Mariner packages (`azl…`) are skipped (≈ half of a month).
  MSRC is the only source for Microsoft cloud services, which have no CPE.
- **NVD** (CVE API 2.0): one query per *exact* inventory CPE pattern (`virtualMatchString` does not do
  prefix matching). First run: CVEs published in the last 120 days; then incremental by lastModified.
  NVD re-analyses old CVEs in bulk, so modifications never import CVEs older than `nvd_max_age_days`.
  Recently added KEV entries without NVD data are fetched individually (structured matching).
- **CISA KEV**: the complete catalog (conditional GET); KEV/exploited status is shown independently of CVSS.
- One record per CVE keeps each source's raw view (`source_data`); the displayed fields are derived with
  documented precedence (`app/vulns/derive.py`) and every change of a tracked field is written to
  `vulnerability_history`.
- **Matching** (`app/vulns/matching.py`): *confirmed* = structured identifier (CPE / MSRC product name) and a
  deployed version inside the affected range / below the fixed build of the same release line — or a
  Microsoft cloud service listed by MSRC; *potential* = structured identifier, version not checkable;
  *unconfirmed* = name/alias in the advisory text only (last 365 days). Known, patched versions produce
  no match. Every match stores the reasons shown in the UI.

### D13 — General news sources filtered to Microsoft topics
heise online, BleepingComputer and WIRED are news sources with `fetch_config.only_matching: true`: an item
is kept only if it falls into one of the portal's categories **and** names a Microsoft product (in the
title, or in the text when a category matched the title — `app/news/categorize.py:in_scope`). Generic
terms such as "ransomware", "AI agents" or "exchange" alone do not qualify. German terms for heise are
part of the rules. `skip_title_prefixes` drops adverts ("heise-Angebot"). IntuneFans was requested too
but offers no feed or public API (client-rendered app); it is not scraped.

### D12 — Cyberattack overview (extra section)
- Sources have a `section` (`news` | `incidents`). Incident sources never appear in Microsoft News.
- **Have I Been Pwned** `/api/v3/breaches` (public, no key): breaches added within `max_age_days`;
  fabricated, spam-list and retired entries are skipped. Shown as *verified*.
- **ransomware.live** `/v2/recentvictims` (public, no key): victims published on ransomware leak sites.
  These are **claims by criminals** — always stored and shown as *claimed / unverified*.
- **Security newsrooms** (BleepingComputer, The Record, DataBreaches.net, SecurityWeek, The Hacker News)
  via RSS: a rule-based classifier (`app/incidents/collect.py`) keeps only articles reporting a breach,
  ransomware or cyberattack on an organisation, extracts the organisation name where the headline allows
  it and recognises Swiss/German/Austrian references for the DACH filter. Shown as *reported*.
- One `incidents` row per (source, external id); re-collection updates rows instead of duplicating them.
  The same incident reported by several sources is intentionally kept per source (different claims,
  different verification levels).

### D14 — Triage and notifications
- **Triage** is stored per CVE in `vulnerability_triage` (not on matches, which are recomputed every run).
  A snapshot of the situation at decision time (KEV, exploited, severity, matched products) lets
  `app/vulns/triage.py:reopen_on_escalation` reopen decisions after each run: any handled status when a
  new product matches, *risk accepted* also when the CVE becomes exploited or more severe. Every change
  goes to `vulnerability_history` with source `triage`.
- **Notifications** (`app/notify/`) run as the last step of a collection run and never fail it. The
  digest covers the window since the last successful delivery (`app_settings` key
  `notifications.state`); the window only advances when a channel delivered. Secrets (Teams webhook URL,
  SMTP password) come from the environment; switches and recipients from `app_settings`
  (`notifications`), edited in the UI. Teams uses a Workflows webhook with an Adaptive Card; email uses
  `smtplib` (STARTTLS/SSL with certificate verification). Titles from feeds are HTML-escaped in emails
  and stripped of Markdown link syntax in cards.

### D15 — Prioritisation: EPSS, due dates, Patch Tuesday, version hints (M10/M12)
- **EPSS** (`app/vulns/epss.py`): the daily FIRST.org CSV (≈3 MB gzip, one request) is applied to every
  CVE in the database after KEV; only changed scores are written. "Highest risk first" sorts exploited
  CVEs first, then EPSS ≥ 10 %, then severity, then EPSS and CVSS.
- **Due dates** (`app/vulns/sla.py`) are computed in SQL, not stored: first relevant match date + days
  per class (exploited / severity), optionally capped by CISA's KEV due date. Policy in `app_settings`
  key `sla`. Decided CVEs have no deadline. The digest lists CVEs on the day they become overdue (each once).
  The local date uses the zone's current UTC offset, so PostgreSQL builds without time-zone data work.
- **Patch Tuesday**: each MSRC record carries its release document id (`msrc_release`, e.g. `2026-Nov`;
  older records were backfilled from the month of first publication). `/api/patch-tuesday/{release}`
  groups the relevant CVEs per product with the KB articles and fixed builds of the matching MSRC
  product variants and the triage progress.
- **Version hints** (`app/vulns/version_hints.py`): per release line, the newest fixed build from MSRC
  and the newest "fixed in" version from NVD ranges — one click in the product dialog enters it as a
  deployed version, which lets the existing matcher confirm or rule out matches.

### D16 — Operations: HTTPS, backup monitoring, retention (M11)
- **HTTPS on the standalone VM**: `docker-compose.https.yml` adds Caddy (internal CA or Let's Encrypt)
  and stops publishing port 8000. The scripts take `COMPOSE_FILE` from `.env`, so one line switches the
  whole tool chain.
- **Backups**: `scripts/backup.sh` writes `app_settings["backup.last"]` via `psql` in the db container
  after the dump was verified. The portal shows its age; once a backup was recorded, a stale one
  (`BACKUP_MAX_AGE_HOURS`) is added as a warning to every digest.
- **Retention** (`app/services/maintenance.py`, off by default): deletes news (not bookmarked) and
  cyberattack entries older than the configured days at the end of each run; collectors skip items older
  than the same limit so they are not collected again. Run history older than 400 days is always
  removed. Vulnerability data is never pruned.

### D17 — Microsoft 365 tenant (M13)
- **One app registration, client credentials** (`app/integrations/microsoft.py`): tokens per scope
  (Graph, Defender) cached in memory until shortly before expiry; `@odata.nextLink` is followed only on the
  same host; a 403 names the missing permission. Everything is optional and read-only; without
  `MS_*` settings the steps are skipped and the UI explains the setup ([microsoft-tenant.md](microsoft-tenant.md)).
- **Switches** in `app_settings["tenant"]` (Service health, Message center, Intune versions, Defender —
  Defender off by default). Each is its own run step with its own failure isolation.
- **Service communications** are upserted into `tenant_items` (kind `issue` / `message`, unique per kind
  and Graph id). The digest gets new unresolved incidents and major / action-required / high-severity
  messages, once each.
- **Intune versions** replace `deployed_versions` of products with `version_source = intune` (OS builds
  limited to the product's MSRC release lines, discovered apps by name pattern) and keep device counts
  per version. The existing version-aware matcher does the rest.
- **Defender exposure** (`device_exposure`, one row per CVE: device count, product names, fixing KBs — no
  device names) is replaced on every sync. A CVE Defender reports for a product that matches one of the
  inventory's names upgrades the match to *confirmed*; unknown CVEs are enriched from NVD (max. 40 per run).

### D18 — Trends, weekly report, saved views and AI summaries (M14)
- **Daily snapshots** (`metric_snapshots`, one row per local day, JSONB values) are taken at the end of
  every run: open / critical / exploited / overdue / high-EPSS / in-progress / handled counts, plus tenant
  incidents and exposed CVEs when the tenant is connected. Point-in-time values cannot be recomputed
  later, so history starts with the first run after the update. Weekly flows (new relevant CVEs,
  decisions, cyberattacks DACH vs elsewhere) are computed from existing tables; "decided" uses the date
  of the CVE's current decision.
- **Weekly report** (`app/services/weekly_report.py`) is one data structure used three ways: the
  printable `/report` page (browser print → PDF), the scheduled weekly email/Teams summary (chosen
  weekday, sent once per ISO week from the run that follows), and "Send summary now".
- **Saved views** are shared (`saved_views`, unique per page/name) and store only the URL query
  of a list page.
- **AI summaries** (`app/news/ai_summary.py`) are optional and off by default: only public article text
  of important news is sent to the Claude API; results are labelled in the UI
  ([ai-summaries.md](ai-summaries.md)). Each article is attempted once; failures are isolated to the
  `ai-summaries` run step.

### D19 — Time frames
- **One filter component** (`TimeRangeFilter`, `lib/timeRange.ts`) for every date-bound view. Presets are
  stored relatively in the URL (`range=30d`, `range=last-quarter`) so links and saved views keep moving with
  the calendar; a custom range uses the page's own from / to parameters. The frontend turns presets into
  concrete dates (browser's local date) before calling the API, so the API only knows plain dates, always
  interpreted in `SCHEDULER_TIMEZONE`.
- **Trends** (`GET /api/trends?from=&to=`, or `?days=`) accept up to three years; ranges up to ~6 months
  are grouped by calendar week, longer ones by calendar month. Only events inside the range are counted, so
  a cut first / last period is marked partial.
- **Reports** (`GET /api/reports/summary?from=&to=`, default the last seven days, at most one year) reuse the
  weekly-report builder; `/api/reports/weekly?end=` stays for links in already-sent weekly messages.

### D20 — Daily use: attention list, search, export
- **Attention** (`app/services/attention.py`, `GET /api/dashboard/attention`):
  - Computed live from the same predicates as the lists it links to. Nothing is stored.
  - Each item carries a level (critical / warning / info) and a deep link into a filtered list.
  - The navigation badges come from the same response, so the counts always agree.
  - The "unread important news" entry uses the shared read state.
- **Search** (`GET /api/search?q=`):
  - Plain `ILIKE` over titles and identifiers (LIKE wildcards escaped), at most six results per group.
  - An exact CVE id or a KB number is matched first.
  - No full-text index: the data set (tens of thousands of rows) does not need one.
- **Deep links**: the open CVE (`cve=`) and tenant item (`item=`) live in the URL. Saved views and
  `anyFilter` ignore them.
- **CSV export** (`app/api/csvexport.py`):
  - The export reuses the list endpoints' filter classes (`VulnFilters`, `IncidentFilters`), so it always
    matches the list.
  - Format: semicolon-separated, UTF-8 with BOM (for Excel), at most 5,000 rows.
  - Formula-like cells are neutralised.
- **Regional incidents**: incident classification also knows German keywords and organisation patterns.
  A source can set `default_country` (CH / DE / AT) for national newsrooms whose articles rarely name the
  country.
- **Planner statistics** are refreshed (`ANALYZE`) right after matching. A catch-up run can add
  thousands of matches at once; stale estimates made the snapshot counts take minutes.

### D21 — Daily operations: priority view, owners, duplicates, outside check
- **Priority view**: without deployed versions, a Windows product matches thousands of CVEs as
  *potential*. `focus=priority` (exploited, KEV, critical, EPSS ≥ 10 %) is the default of the plain
  Security page; a search or any filter switches to all matches. The lasting fix is entering versions,
  so the Products page and the attention list point to the products that cause most potential matches.
- **Owner and ticket** live in `vulnerability_assignments`, not in `vulnerability_triage`, because "open"
  deletes the triage row. The owner is free text: there are no user accounts to pick
  from. *My items* matches the name set in the browser, case-insensitively. Changes go to the CVE
  history (source `assignment`).
- **Duplicate cyberattacks** (`app/incidents/dedupe.py`): every source keeps its row (D12).
  `duplicate_of_id` links the other reports to the best one (verified > reported > claimed >
  unverified, then earliest). Grouping: normalised organisation name (legal forms, accents, domains
  removed), disclosed within 7 days, at least two sources. Recomputed for the last 60 days in every run;
  lists, counts, digest, trends and report show only main reports.
- **Standing problems** are remembered per day in the notification state, so a failing source is
  reported once a day instead of three times.
- **Outside check**: `GET /api/health/collection` (public, operational state only, 503 on a problem)
  and `scripts/healthcheck.sh` (cron on the VM or another machine; Teams/email via curl; alert on
  start, daily reminder, recovery).
- **Code splitting**: every page except the Dashboard loads on demand (`React.lazy`).
- The Tenant menu item and the *On my devices* filter are hidden while no tenant is configured.

### D22 — Kept current, rollout checklist, source health
- **Kept current** (`products.update_window_days`, `app/vulns/matching.py`): only used while a product
  has no deployed versions. A structured hit whose fix is known (NVD `versionEndExcluding`, MSRC fixed
  build / KB) and older than the window does not match; newer fixes and CVEs without a fix stay
  potential. The fix date is the CVE's publication date, a deliberate approximation. Matching is fully
  recomputed every run, so CVEs age out of the window by themselves.
- **Rollout checklist** (`patch_rollouts`, `app/vulns/rollouts.py`): one row per (release, product)
  that is rolled out. Ticking marks a release CVE *patched* (triage, with history) once all of its
  affected products are ticked; handled decisions are kept, unticking never reopens. The reminder
  checks the latest month (MSRC can publish two documents per month, "2026-Dec" and "Dec-2026") after
  seven days.
- **Source health** (`app/news/source_health.py`): computed, not stored, from `last_error`,
  `last_success_at` and the newest collected item: failing < 3 days, broken ≥ 3 days (advice derived
  from the error text), quiet = no new item for 60 days. Broken sources are a warning in *Needs
  attention* and a once-a-day digest problem.

### D23 — Service status and updates from the web interface
- **Service status** (`app/servicestatus/`): the worker reads public status pages every
  `SERVICE_STATUS_MINUTES` (no accounts, keys or tenant connection) — status.cloud.microsoft and
  status.dev.azure.com, the Statuspage API of NinjaOne and Huntress, Bitwarden's Hund.io page (HTML +
  Atom feed; its JSON API needs a key) and the "Printix" component of Tungsten Automation's incident.io
  page. States are normalised (operational / maintenance / degraded / partial / major / unknown) and
  every change is stored as a **period**; uptime and the daily bars are computed from the periods.
  Time without a check (worker down, page unreachable) becomes `unknown` and is left out of the uptime.
  Outages appear in *Needs attention* and as a menu badge.
- **Updates** (`app/services/updater.py`, `scripts/self-update.sh`, `scripts/install-updater.sh`):
  standalone VM only. The web container drops an empty request file into a shared folder; a root
  systemd path unit on the host runs the git fast-forward and `update-standalone.sh`, and writes state,
  commit lists and the log back (read-only mount). The container never gets the Docker socket — that
  would equal root on the host for anyone who can reach the portal.

## 3. Module layout (backend)

```
backend/app/
  config.py            settings (pydantic-settings)
  db.py                engine, session factory, advisory-lock helpers
  logging.py           JSON logging
  models/              SQLAlchemy models (one module per domain)
  api/                 FastAPI routers + dependencies (db session, cross-site guard)
  services/            domain logic used by API and worker (status, settings, …)
  collectors/          (M3, M5) RSS/HTML/API collectors behind a common interface
  matching/            (M6) vulnerability ↔ product matching
  worker/              scheduler, leader election, run orchestration
  cli.py               prestart (migrate + seed), collect, worker healthcheck
```

## 4. Database schema

Tables marked **M1** are created in milestone 1; the others are designed now and created by the migration of the milestone that implements them (the design may still be refined then).

### Settings
| Table | Key columns | Notes |
| --- | --- | --- |
| `app_settings` **M1** | key (pk), value (jsonb), updated_at | runtime-editable settings |
| `worker_heartbeats` **M1** | worker_id (pk), hostname, version, started_at, last_seen_at, is_leader | dashboard “collection status” and health |

### News (M3/M4)
| Table | Key columns | Notes |
| --- | --- | --- |
| `sources` | id, key (unique), name, kind (rss/atom/html/api), url, enabled, default_categories (text[]), fetch_config (jsonb), etag, last_modified, last_success_at, last_error, created_at, updated_at | the configurable source registry; seeded from `config/sources.yaml` |
| `articles` | id, source_id, title, normalized_title, url, canonical_url (unique), published_at, collected_at, updated_at, summary, content_excerpt, categories (text[]), relevance_score (0–100), importance (low/normal/high/critical), categorisation_confidence, raw (jsonb) | dedup by canonical URL (unique) and normalised title + time window |
| `article_state` | article_id (pk), is_read, read_at, is_bookmarked, bookmarked_at | shared read/bookmark state |

### Vulnerabilities (M5/M6)
| Table | Key columns | Notes |
| --- | --- | --- |
| `vulnerabilities` | id, cve_id (unique), title, description, published_at, last_modified_at, cvss_score, cvss_vector, cvss_version, severity, cwes (text[]), exploited (MSRC), publicly_disclosed, is_kev, kev_date_added, kev_due_date, kev_ransomware, kev_required_action, has_patch, mitigations, references (jsonb), source_flags (msrc/nvd/kev), content_hash, first_seen_at, updated_at | one row per CVE, merged from all sources |
| `vulnerability_affected` | id, vulnerability_id, source (nvd/msrc), vendor, product, cpe_match, version_start_incl/excl, version_end_incl/excl, msrc_product_id, msrc_product_name, kb_articles (text[]), fixed_build, remediation_url | raw affected-product statements per source |
| `vulnerability_history` | id, vulnerability_id, changed_at, source, run_id, changes (jsonb: field → {old, new}) | change detection; never deleted |
| `products` | id, name, vendor, aliases (text[]), cpe_patterns (text[]), msrc_product_names (text[]), deployed_versions (jsonb), is_cloud_service, enabled, notes | editable inventory, seeded from `config/products.yaml` |
| `vulnerability_matches` | id, vulnerability_id, product_id (unique pair), confidence (confirmed/potential/unconfirmed), reasons (jsonb), matched_on, first_matched_at, updated_at, dismissed | result of the matching engine |

### Cyberattacks (extra)
| Table | Key columns | Notes |
| --- | --- | --- |
| `incidents` | id, source_id, external_id (unique per source), kind (breach/ransomware/attack), verification (verified/claimed/reported/unverified), organisation, domain, title, summary, url, occurred_at, disclosed_at, collected_at, country, sector, threat_actor, records_affected, data_classes (text[]), tags (text[]), raw (jsonb), duplicate_of_id → incidents | `sources.section` = `incidents` feeds this table |

### Triage (extra)
| Table | Key columns | Notes |
| --- | --- | --- |
| `vulnerability_triage` | vulnerability_id (pk), status (in_progress/patched/not_affected/risk_accepted), note, snapshot (jsonb), updated_at | no row = open |
| `vulnerability_assignments` | vulnerability_id (pk), owner, ticket, updated_at | index on lower(owner); no row = unassigned |
| `patch_rollouts` | id, release, product_id → products, done_at, note | unique (release, product_id); row = rolled out |

### Service status (D23)
| Table | Key columns | Notes |
| --- | --- | --- |
| `service_providers` | key (pk), name, page_url, last_checked_at, last_success_at, error, incidents (jsonb) | incidents = the provider's current / recent list, replaced every check |
| `service_components` | id, provider_key → service_providers, key (unique per provider), name, group_name, position, status, note, status_since, first_seen_at, last_checked_at, retired | retired = no longer listed by the provider (history kept) |
| `service_status_periods` | id, component_id → service_components, status, started_at, ended_at | open period (ended_at NULL) = current state; kept 400 days |

### Collection (M7)
| Table | Key columns | Notes |
| --- | --- | --- |
| `collection_runs` | id, trigger (scheduled/manual/catch-up), status (queued/running/succeeded/partial/failed/interrupted), queued_at, started_at, finished_at, heartbeat_at, stats (jsonb), error_summary | also the manual-trigger queue |
| `collection_run_steps` | id, run_id, step, status, started_at, finished_at, items_seen/new/updated, error | one row per workflow step / source → failure isolation is visible |
| `collector_state` | key (pk), value (jsonb), updated_at | incremental cursors (NVD lastMod window, MSRC month, KEV catalog version) |

## 5. Docker Compose design (Coolify)

- `web` and `worker` both declare the **same `build:`** and the **same `image:` name**. The Coolify docs do not describe image sharing between services; declaring `build:` on both is the defensive choice: whichever order Coolify uses, both services get the image, and the second build is fully served from the build cache (identical layers, no second real build).
- `web`: `expose: ["8000"]` only — no `ports:`. Coolify domain: `https://<host>:8000` on service `web`.
- `worker`: no ports, no domain; `depends_on: web: condition: service_healthy`; healthcheck on its heartbeat file; `stop_grace_period: 60s` so a running step can finish.
- `db`: `postgres:17-alpine`, named volume `pgdata`, `pg_isready` healthcheck, no ports.
- All services: `restart: unless-stopped`, `init: true` (signal forwarding / zombie reaping), healthchecks, non-root application user (`app`, uid 10001) in the image.
- Variables: required ones as `${VAR:?}` (Coolify blocks the deploy until they are set), optional ones as `${VAR:-default}`. Mark runtime secrets as **not available during build** in Coolify.

## 6. Data persistence & backups (M8)

PostgreSQL data lives in the named volume `pgdata`, which Coolify keeps across deployments. Volumes are not backups: `scripts/backup.sh` creates verified, checksummed `pg_dump` archives outside the repository and outside the containers (retention `KEEP_DAYS`), `scripts/restore.sh` restores them after taking a safety backup. Scheduling, off-site copies and restore tests: [backup-restore.md](backup-restore.md).

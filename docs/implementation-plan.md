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
| Extra: Triage | ✅ done — per-CVE decision (in progress / patched / not affected / risk accepted) with note and history, bulk update, automatic reopening on escalation; dashboard counts only open risk |
| Extra: Notifications | ✅ done — digest after each run to Teams (Workflows webhook) and/or SMTP email, no repeats, run failures reported, test + preview ([notifications.md](notifications.md)) |
| M10 Prioritisation | ✅ done — EPSS scores (daily, FIRST.org), remediation due dates with policy (overdue / due soon on dashboard, filter, digest), Patch Tuesday page per Microsoft release (affected products, KBs, fixed builds, progress) |
| M11 Operations | ✅ done — HTTPS for the standalone VM with Caddy ([https-standalone.md](https-standalone.md)), backup monitoring (age in UI, warning in digest), optional data retention, database size |
| M12 Version-aware matching | ✅ done — suggested deployed versions per product from MSRC fixed builds / NVD "fixed in" versions (the matcher already compared versions; most matches were "potential" only because none were entered) |
| M13 Microsoft 365 tenant | ✅ done — optional read-only tenant connection ([microsoft-tenant.md](microsoft-tenant.md)): Service health + Message center page and digest section, deployed versions from Intune, Defender device exposure (confirms matches, "on my devices" filter), Sign in with Microsoft with Admin / Reader app roles. Tested against recorded API responses; live tenant test by the operator |
| M14 Insights & usability | ✅ done — **Trends** page (open / overdue / exploited over time, new vs closed per week, cyberattacks DACH vs elsewhere; daily snapshots), printable **Weekly report** with scheduled weekly email/Teams summary, per-user **saved views** on News / Security / Cyberattacks / Tenant, optional **AI summaries** of important news with Claude ([ai-summaries.md](ai-summaries.md)) |
| Extra: Time frames | ✅ done — one time-frame filter (relative presets such as last 30 days / last quarter, or a custom from–to range) on News, Security, Cyberattacks, Tenant, Trends (any range up to 3 years, weekly or monthly bars) and the report (any period up to a year); complete [setup-guide.md](setup-guide.md) |
| Extra: Daily use | ✅ done — **Needs attention** list on the Dashboard with navigation badges, global **search** (Ctrl K) over CVEs / KBs / news / cyberattacks / tenant / products, shareable links to one CVE or tenant item, **CSV export** of Security and Cyberattacks, grouped navigation; 10 new researched sources (Windows IT Pro, Exchange and Entra blogs, Office 365 for IT Pros, Born, ZDI; heise Security, inside-it.ch, Netzwoche, Born security for DACH cyberattacks) with German-language incident detection |
| Extra: Daily operations | ✅ done — **Priority** view on Security (default) and a Products card / attention item for entering deployed versions; **owner and ticket** per CVE with *My items*; cyberattacks reported by several sources shown **once** (*Also reported by*); standing problems reported once a day; outside **health check** (`scripts/healthcheck.sh`, `/api/health/collection`); `scripts/enable-https.sh`; pages loaded on demand; Tenant menu hidden without a tenant. The Intune/tenant connection stays unused by choice |
| Extra: Less noise, rollouts, sources | ✅ done — **Kept current** products (updates within N days: older fixes count as installed, no versions needed); **rollout checklist** per Patch Tuesday release (ticking marks CVEs patched, reminder after 7 days); **source health** (broken after 3 days of errors, quiet after 60 days without news, advice and *Change URL* / *Disable*, warning in Needs attention and digest) |
| Extra: No sign-in | ✅ done — accounts, sign-in (local and Microsoft) and roles removed; access is controlled by NetBird in front ([no-sign-in.md](no-sign-in.md)); shared read state and saved views, per-browser name, stateless cross-site guard |
| M8 Deployment & backups | ✅ done — Coolify + standalone guides; `scripts/backup.sh` / `restore.sh` (verified dumps, checksums, retention, safety backup before restore), cron + off-site docs; restore round-trip tested |
| M9 Hardening | ⚙️ security review + dependency audit done ([security-review.md](security-review.md)); https-only fetching incl. redirects, link sanitising, route-auth test. Acceptance criteria 2–4 wait for the Coolify deployment (see below) |

### Acceptance criteria (status 2026-12-08)

| # | Criterion | Status |
| --- | --- | --- |
| 1 | Built with Docker Compose | ✅ running on the Proxmox VM (standalone overlay) |
| 2 | Deployed from GitHub via Coolify | ⏳ guide ready ([deployment-coolify.md](deployment-coolify.md)); not yet deployed — Coolify not ready |
| 3 | Push to main triggers deployment | ⏳ with Coolify (GitHub App webhook); standalone uses `update-standalone.sh` |
| 4 | Dashboard via HTTPS | ⏳ with Coolify/Traefik; standalone serves HTTP on the LAN only |
| 5 | Authentication | ✅ tests + live |
| 6 | News collected and categorised | ✅ 5 sources live, categorisation tests |
| 7 | No duplicate articles | ✅ canonical URL + normalised title dedup, tests |
| 8 | Vulnerabilities from MSRC, NVD, CISA | ✅ live run + tests |
| 9 | Matching with configurable inventory | ✅ editable inventory, tests |
| 10 | Confirmed vs potential | ✅ plus *unconfirmed*, with reasons |
| 11 | Known exploited highlighted | ✅ KEV badges, dashboard card |
| 12 | Daily 06:00 Europe/Zurich | ✅ scheduler + catch-up, tests |
| 13 | History and errors visible | ✅ Collection History page |
| 14 | Manual collection | ✅ "Run collection now" |
| 15 | Data survives deployments/restarts | ✅ named volume `pgdata`; updates keep data |
| 16 | Backups and restore documented | ✅ [backup-restore.md](backup-restore.md), round-trip tested |
| 17 | Maintained only via GitHub + Coolify | ⏳ after 2–4; no manual steps besides env variables are needed |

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

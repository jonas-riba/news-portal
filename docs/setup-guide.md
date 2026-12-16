# Setup and operations guide

This guide covers the whole life of a Microsoft Intelligence Portal installation, end to end:
- what it is and how it is built;
- installing it on a VM;
- every configuration option;
- the first steps in the web interface;
- day-to-day use;
- updates, backups and troubleshooting.

Topics that need more detail have their own documents, linked at each step and in the
[document index](#document-index) at the end. For the people who only **use** the portal, there is a
short [user manual](user-manual.md).

---

## 1. What the portal does

A self-hosted web application for an IT team that runs Microsoft 365 and Windows. Three times a day (06:00, 12:00 and 17:00 by default) it collects:

| Area | Sources | Page |
|---|---|---|
| Microsoft news | Intune, Teams, Security, Windows IT Pro, Exchange and Entra blogs, Microsoft 365 Roadmap, Intune "What's new"; Office 365 for IT Pros, Born's Tech and Windows World, Zero Day Initiative, heise, BleepingComputer and WIRED (filtered to Microsoft topics) | **Microsoft News** |
| Vulnerabilities | MSRC security updates, NVD, CISA KEV (known exploited), FIRST EPSS (exploit probability) | **Security & Vulnerabilities**, **Patch Tuesday** |
| Cyberattacks | Have I Been Pwned (verified breaches), ransomware.live (leak-site claims), international security newsrooms and German-language ones (heise Security, inside-it.ch, Netzwoche, Born's security category) for the DACH region | **Cyberattacks** |
| Your tenant (optional) | Microsoft Graph Service health and Message center, Intune, Defender for Endpoint | **Microsoft 365 Tenant** |

Vulnerabilities are matched against an editable **product inventory** (*Monitored Products*). Each match
is labelled *confirmed*, *potential* or *unconfirmed*. Matched CVEs get a remediation **due date** and can be
**triaged**: in progress, patched, not affected or risk accepted.

On top of the collected data:
- **Dashboard** with the current risk.
- **Trends** over any time frame.
- Printable **report** for any period, plus an optional weekly management summary.
- **Notifications** to Microsoft Teams and/or email after each run.
- Per-user **saved views**.
- Optional **AI summaries** of important news.

Nothing is sent to third parties except the data-source requests themselves and these optional parts, each
switched on by you:
- Teams and email notifications;
- the Microsoft 365 tenant connection;
- AI summaries (Anthropic).

## 2. Architecture at a glance

```
               browser (LAN / VPN)
                     │  HTTP :8000   or   HTTPS :443 via Caddy (optional)
              ┌──────▼──────┐
              │     web     │  FastAPI + the built React app (one container)
              └──────┬──────┘
                     │
              ┌──────▼──────┐        ┌─────────────┐
              │  PostgreSQL │◄───────┤   worker    │  scheduler: collection runs,
              │   (db)      │        └──────┬──────┘  queue for manual runs, housekeeping
              └─────────────┘               │
                 volume pgdata              ▼
                                   public sources, Microsoft Graph / Defender,
                                   Teams webhook, SMTP, Anthropic API (each optional)
```

- **Three containers** from `docker-compose.yml`: `web`, `worker` and `db`. `web` and `worker` use the same image.
- **Data** lives only in the Docker volume `pgdata`. The containers can be rebuilt at any time.
- **Database migrations** run automatically when `web` starts.
- **Configuration**: secrets and server settings come from environment variables (`.env`). Everything else is set in
  the web interface and stored in the database.
- **Deployment branch**: `main`. The VM pulls it with `scripts/update-standalone.sh`.

Design decisions and the database schema: [architecture.md](architecture.md).

## 3. Requirements

| | |
|---|---|
| VM | Ubuntu Server 24.04 LTS, 2 vCPU, 4 GB RAM, 32 GB disk (a VM, not an LXC container) |
| Network | Fixed IP on the LAN, outbound HTTPS to the data sources; **no inbound access from the internet** |
| Software | Docker Engine with the Compose plugin from Docker's own packages (`get.docker.com`) |
| Optional | NVD API key (free, faster NVD collection), Teams channel / SMTP mailbox, Entra app registration, Anthropic API key |

## 4. Installation (Proxmox VM)

The full step-by-step guide is in [deployment-standalone.md](deployment-standalone.md). In short:

```bash
# 1. Docker
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker $USER          # log out and in again

# 2. Code
git clone https://github.com/jonas-riba/news-portal.git ~/news-portal
cd ~/news-portal

# 3. Configuration (see section 5)
cp .env.example .env && chmod 600 .env
sed -i "s/^APP_SECRET_KEY=.*/APP_SECRET_KEY=$(openssl rand -hex 32)/" .env
sed -i "s/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=$(openssl rand -hex 24)/" .env
nano .env        # ADMIN_INITIAL_PASSWORD; for plain HTTP remove the COOKIE_SECURE=true line

# 4. Start
docker compose -f docker-compose.yml -f docker-compose.standalone.yml up -d --build
docker compose -f docker-compose.yml -f docker-compose.standalone.yml ps   # all "healthy" after ~1 min
```

Open `http://<vm-ip>:8000` and sign in as `admin` with `ADMIN_INITIAL_PASSWORD`. Then change the password
(account menu → *Change password*).

On first start, the worker sees that no scheduled run has happened yet and starts a **catch-up collection run**.
The first run takes about 5–10 minutes because it loads several months of vulnerability data; later runs are
much shorter. Follow it under *Collection History*.

**HTTPS (recommended):** switch the VM to HTTPS with the included Caddy overlay by changing `.env`. See
[https-standalone.md](https-standalone.md). *Sign in with Microsoft* requires HTTPS.

**Coolify:** the same compose file deploys to Coolify without code changes. See [deployment-coolify.md](deployment-coolify.md).

## 5. Configuration reference (`.env`)

`.env` lives only on the server and is git-ignored. **Never commit it.** `.env.example` is the template.
After a change, run `docker compose up -d` (or `./scripts/update-standalone.sh`) so the containers pick it up.

### Required

| Variable | Purpose |
|---|---|
| `APP_SECRET_KEY` | Signs sessions and sign-in cookies — long random value (`openssl rand -hex 32`) |
| `POSTGRES_PASSWORD` | Database password (`openssl rand -hex 24`) |
| `ADMIN_INITIAL_PASSWORD` | Password of the first administrator (min. 12 characters); only used while no user exists. Not needed with `AUTH_MODE=none` |

### General (defaults shown)

| Variable | Default | Purpose |
|---|---|---|
| `ADMIN_USERNAME` | `admin` | Name of the first administrator |
| `POSTGRES_DB` / `POSTGRES_USER` | `intel` | Database name / user |
| `APP_ENV` | `production` | `production` hides the interactive API documentation (`/api/docs`) |
| `LOG_LEVEL` | `INFO` | `DEBUG` for troubleshooting |
| `SCHEDULER_TIMEZONE` | `Europe/Zurich` | Time zone for the schedule, due dates, reports and date filters |
| `COLLECTION_TIMES` | `06:00,12:00,17:00` | Times of the collection runs each day, comma-separated (e.g. `06:00` for one run a day). The old `COLLECTION_HOUR` / `COLLECTION_MINUTE` are no longer used |
| `NVD_API_KEY` | – | Optional, free; makes NVD collection about 10× faster |
| `MSRC_MONTHS` | `3` | Months of MSRC security update documents kept current |
| `WEB_CONCURRENCY` | `2` | Web server worker processes |
| `COOKIE_SECURE` | `true` | Must be `true` behind HTTPS; `false` only for plain HTTP on the LAN |
| `WEB_PORT` | `8000` | Host port in the plain-HTTP standalone setup |
| `SESSION_IDLE_HOURS` | `12` | A sign-in ends after this many hours without activity |
| `SESSION_ABSOLUTE_HOURS` | `168` | A sign-in ends after this many hours at the latest (7 days) |
| `LOGIN_MAX_FAILURES` | `5` | Failed sign-ins per user name before a temporary lock (per IP address: four times this) |
| `LOGIN_FAILURE_WINDOW_MINUTES` | `15` | Window in which failures are counted; the lock lifts once older failures leave it |

Other settings in `backend/app/config.py` (database host and port, pool size, NVD history depth, heartbeat
and queue intervals) are internal defaults for the Docker setup and do not need changing.

### Notifications ([notifications.md](notifications.md))

| Variable | Purpose |
|---|---|
| `TEAMS_WEBHOOK_URL` | Teams Workflows webhook ("Post to a channel when a webhook request is received") — treat like a password |
| `SMTP_HOST`, `SMTP_PORT` (587), `SMTP_SECURITY` (`starttls`), `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_FROM` | Email delivery |
| `HEALTHCHECK_EMAIL_TO` | Recipient of the outside health check's emails (section 10); the Teams webhook is used as well |

### Backups ([backup-restore.md](backup-restore.md))

| Variable | Default | Purpose |
|---|---|---|
| `BACKUP_MAX_AGE_HOURS` | `26` | Older last backup → warning on the dashboard and in every digest |

### Microsoft 365 tenant and Entra sign-in ([microsoft-tenant.md](microsoft-tenant.md))

| Variable | Purpose |
|---|---|
| `MS_TENANT_ID`, `MS_CLIENT_ID`, `MS_CLIENT_SECRET` | Read-only app registration (Service health, Message center, Intune, optionally Defender) |
| `ENTRA_LOGIN` | `true` shows *Sign in with Microsoft* (needs HTTPS) |
| `ENTRA_ADMIN_ROLE` / `ENTRA_READER_ROLE` | App role names for administrators / read-only users (`Portal.Admin` / `Portal.Reader`) |
| `ENTRA_REDIRECT_URI` | Exact redirect URI registered in Entra, e.g. `https://portal.example.ch/api/auth/entra/callback` |

### AI summaries ([ai-summaries.md](ai-summaries.md))

| Variable | Default | Purpose |
|---|---|---|
| `ANTHROPIC_API_KEY` | – | Enables the option in Settings (off until switched on there) |
| `AI_SUMMARY_MODEL` | `claude-opus-5-5` | Claude model |
| `AI_SUMMARIES_PER_RUN` | `20` | Cost cap: maximum articles summarised per run |

### Sign-in ([no-sign-in.md](no-sign-in.md))

| Variable | Default | Purpose |
|---|---|---|
| `AUTH_MODE` | `login` | `none` switches the sign-in off: every visitor is the administrator. Only behind an authenticating proxy such as NetBird |
| `WEB_BIND` | `0.0.0.0` | Standalone: host address the web port listens on. With `AUTH_MODE=none` use `127.0.0.1` or the VM's NetBird address |

### HTTPS with Caddy, standalone only ([https-standalone.md](https-standalone.md))

| Variable | Purpose |
|---|---|
| `COMPOSE_FILE=docker-compose.yml:docker-compose.https.yml` | Use the Caddy overlay instead of plain HTTP |
| `SITE_ADDRESS` | IP or host name the certificate is issued for |
| `CADDY_TLS` | `internal` (own CA, LAN) or an email for a public Let's Encrypt certificate |

`./scripts/enable-https.sh 192.168.1.50` sets these three for you, checks the result and rolls back if
HTTPS does not answer.

## 6. First steps in the web interface

Work through these once after installation, as administrator, in **Settings** and the inventory pages:

1. **Change the admin password**: account menu → *Change password*.
2. **Monitored Products**: the inventory starts with common Microsoft products and a few others (from
   `config/products.yaml`).
   - Remove what you do not run and add what you do. Each product has CPE patterns (for NVD) and MSRC product names.
   - Enter the **deployed versions** where possible. Suggested versions appear next to each product. With
     versions, matches become *confirmed* instead of *potential*.
3. **Sources**: all news, vulnerability and cyberattack sources (initially from `config/sources.yaml`). Switch off
   what you do not need.
4. **Settings → Remediation due dates**: days to fix per severity (default: exploited/KEV 7, critical 14,
   high 30, medium 90, low 180). You can switch due dates off entirely.
5. **Settings → Notifications**:
   - Switch on Teams and/or Email, choose the content and recipients, and enter the portal address used for links.
   - Optionally switch on the **weekly management summary** and pick its weekday.
   - Use *Send test message* to check delivery.
6. **Settings → Data retention** (optional): delete old news and cyberattack entries after N days.
7. **Settings → Microsoft 365 tenant** (optional): appears as configured when the `MS_*` variables are set.
   Switch the parts (Service health, Message center, Intune versions, Defender) on or off.
8. **Settings → AI summaries of news** (optional): switch on once `ANTHROPIC_API_KEY` is set.
9. **Backups**: set up the daily cron job (section 9). Its first run appears in Settings → Backups.

### Users and roles

- **Administrator**: can do everything.
- **Reader**: read-only. A reader can read everything and manage their own read/bookmark state and saved
  views, but cannot change data or settings.
- The **local administrator** comes from `ADMIN_USERNAME` / `ADMIN_INITIAL_PASSWORD`. It is always kept as
  emergency access.
- **More users** sign in with Microsoft (`ENTRA_LOGIN=true`): assign them the app role `Portal.Admin` or
  `Portal.Reader` in Entra. Users without a role are refused. Setup: [microsoft-tenant.md](microsoft-tenant.md).
- **Forgotten local password**:
  `docker compose exec web python -m app.cli reset-password admin`. It prompts for the new password and
  signs the user out everywhere.

## 7. Using the portal

| Page | What it is for |
|---|---|
| **Dashboard** | Current risk at a glance: open / exploited / overdue CVEs, new important news, cyberattacks in DACH, tenant incidents, backup and run status |
| **Microsoft News** | Categorised, deduplicated news; importance, read/unread, bookmarks, "mark all read", AI summaries if enabled |
| **Security & Vulnerabilities** | CVEs matched to your products: *Priority* view by default (exploited, KEV, critical or EPSS ≥ 10 %) or *All matches*; filters (severity, exploited, EPSS, deadline, product, triage, owner, *My items*, on my devices); detail with history; triage and owner / ticket (single and bulk) |
| **Patch Tuesday** | Per Microsoft monthly release: affected products, KBs, fixed builds, progress, and a **rollout checklist**: tick a product once the update is deployed; a CVE is marked patched when all its affected products are ticked |
| **Cyberattacks** | Breaches, ransomware claims (unverified) and incident reports, filter for CH/DE/AT. The same attack reported by several sources is shown once, with *Also reported by* |
| **Microsoft 365 Tenant** | Service health incidents and Message center posts of your tenant. The menu item (and the *On my devices* filter) only appears when a tenant is connected |
| **Trends** | Open / overdue / exploited over time; new vs closed and cyberattacks per week or month |
| **Weekly Report** | Printable management summary for any period; *Print / save as PDF* |
| **Monitored Products** | The inventory the matching is based on (admins edit). The card *Make the numbers exact* lists products whose matches stay "potential" because no version is entered; there you enter versions or mark a product **Kept current** |
| **Sources** | Collection sources and their health (admins edit). *Broken* (failing for 3+ days) and *quiet* (nothing new for 60+ days) sources come with advice and *Change URL* / *Disable* buttons; *Needs action* shows only those |
| **Collection History** | Every run with its steps, counts and errors; *Run now* starts a manual run |
| **Settings** | Account, schedule, notifications, due dates, retention, tenant, AI, backups, database, worker |

The navigation is grouped into *Overview*, *Intelligence* and *Administration*. Below it, a
*System / Light / Dark* switch sets the colour theme. The choice is stored per browser, and printing always
uses the light theme.

### Daily routine

- **Needs attention** (top of the Dashboard) lists only what needs action now, most urgent first. Each
  entry links to the matching filtered list:
  - exploited CVEs not yet triaged;
  - overdue CVEs and CVEs due within seven days (when due dates are on);
  - open tenant incidents and Message center posts with an action due within 14 days (when the tenant is
    connected);
  - a failed or overdue collection run, failing sources, a stale backup;
  - sources failing for three days or more (warning), and sources with nothing new for 60 days;
  - the latest Patch Tuesday release when it is more than seven days old and not yet rolled out to every
    affected product;
  - important news you have not read (last 30 days);
  - open CVEs assigned to you (owner = your user or display name);
  - for admins: potential matches on products without deployed versions (entering versions turns them
    into confirmed matches or removes them);
  - cyberattacks in CH/DE/AT in the last seven days.

  "All clear" means there is nothing to do. The list refreshes every five minutes.
- **Badges** in the navigation show the same counts:
  - Security: exploited untriaged + overdue;
  - Tenant: open incidents;
  - News: your unread important news.
- **Search** (`Ctrl K` / `⌘ K`, `/`, or the search button) finds CVEs (number, KB number or title), news,
  cyberattacks, tenant items, products and pages in one box. Use the arrow keys and press Enter to open.
  A CVE or tenant item opens directly in its detail panel.
- **Links to one item**: `/security?cve=CVE-…` and `/tenant?item=…` open that item's detail panel. You can
  paste these links into tickets or chats.
- **CSV export** on Security and Cyberattacks exports the current filter (up to 5,000 rows). The file is
  UTF-8 and semicolon-separated, so Excel opens it directly. Cells that start with `=`, `+`, `-` or `@` are
  prefixed with `'` so Excel cannot run them as formulas.

### Filtering by time frame

News, Security, Cyberattacks, Tenant, Trends and the report all have a **time-frame filter**:

- **Presets**: last 7 / 30 / 90 days, last 6 / 12 months, this or last month / quarter / year.
- **Custom range…** shows *from* and *to* date fields.

Presets are **relative**: a link or saved view with "Last 30 days" always shows the last 30 days from today.
A custom range stays fixed.

What the time frame applies to on each page:

| Page | Date the filter uses |
|---|---|
| News | Publication date |
| Security | CVE publication date |
| Cyberattacks | Disclosure date |
| Tenant | Last update of the incident or post |
| Trends | Range shown (up to three years); bars are per week up to about six months, per month for longer ranges |
| Report | Period summarised (up to one year); *Previous / Next* moves by the same length |

Trends history only exists from the first collection run after the M14 update: earlier daily values cannot be
reconstructed.

### Kept current products

Entering versions is the most exact way to rule out fixed CVEs, but versions change every month. For a
product that updates itself (Chrome, Edge, Microsoft 365 Apps) or that you patch on a schedule, open it
under *Monitored Products* and switch on **Kept current** with the number of days within which updates are
installed (default 30; the *Kept current* button on the card sets 30).

- A CVE whose update is older than that no longer matches the product.
- A newer one stays *potential* ("update released 5 days ago — check that it is installed").
- A CVE without a known fix stays *potential*.
- Entered versions take precedence over this setting.

The update date is the CVE's publication date. For a CVE that was published long before its fix (rare),
the portal assumes the fix too early. Enter versions for products where that matters.

### Saved views

On News, Security, Cyberattacks and Tenant:
- **Views → Save current filters…** stores the current filters, including the time frame, under a name.
- Views are personal (per user). Saving under an existing name replaces that view.

### The collection runs

- **When**: at each time in `COLLECTION_TIMES` (default 06:00, 12:00 and 17:00). If a run is still busy
  at the next time, that time is skipped; runs never overlap.
- **If the server was down**: one catch-up run starts automatically after start.
- **Warning**: *Needs attention* reports a missing run when the last success is older than the longest
  gap between two scheduled times plus six hours (19 hours with the default times).
- **What it does**, in order:
  1. News and cyberattack sources.
  2. MSRC, NVD, CISA KEV and EPSS.
  3. The tenant parts (when configured).
  4. Linking cyberattack duplicates (the same organisation from several sources within seven days).
  5. Matching.
  6. AI summaries (when on).
  7. Retention.
  8. The snapshot for Trends (one per day; the day's last run counts).
  9. Notifications: a digest is sent only when something is new or a problem needs attention. A problem
     that persists (a failing source, an old backup) is reported once a day, not after every run.
     Sources failing for three days or more are named in it.
- **Failures**: each step is isolated, so one failing source does not stop the rest. The run is marked
  *partial*, and failures appear in Collection History and in the digest.

## 8. Updating

```bash
cd ~/news-portal && ./scripts/update-standalone.sh
```

The script:
1. pulls `main`;
2. rebuilds the image;
3. restarts the containers;
4. runs the database migrations automatically.

The data volume is kept. If `.env` sets `COMPOSE_FILE` (HTTPS), the script uses it.

Check afterwards:
- `docker compose ps`: all containers *healthy*.
- Settings → *Worker* shows **Online**, and *Database* shows the new schema revision.

## 9. Backups and restore

Full details, including off-site copies and a restore test, are in [backup-restore.md](backup-restore.md).

```bash
./scripts/backup.sh                                   # verified dump to ~/news-portal-backups/
./scripts/restore.sh ~/news-portal-backups/<file>.dump  # takes a safety backup first
```

Run the backup daily from cron after the collection run:

```cron
30 6 * * * cd $HOME/news-portal && ./scripts/backup.sh >> $HOME/news-portal-backups/backup.log 2>&1
```

- **Keep a copy off the VM**: use Proxmox Backup or rsync to a NAS.
- **Treat dumps like credentials**: they contain password hashes and sessions.
- **What is not in a backup**: `.env` (keep it in your password manager) and the code (it is in Git).

## 10. Monitoring and troubleshooting

| Symptom | Check |
|---|---|
| Page does not load | `docker compose ps`; `docker compose logs --tail 100 web` |
| No new data | Collection History (last run, failed steps); Settings → Worker must be **Online**; `docker compose logs --tail 200 worker` |
| A source keeps failing | Sources page: after three days it is marked *broken* with advice based on the error (moved, blocked, gone); temporary outages heal on the next run |
| NVD slow / rate-limited | Set `NVD_API_KEY` |
| No Teams / email messages | Settings → Notifications: channel *configured*? *Send test message*; the card shows the last result per channel |
| "Backup overdue" on the dashboard | cron job and `backup.log` |
| Sign in with Microsoft fails | Error text on the login page; [microsoft-tenant.md → Troubleshooting](microsoft-tenant.md#troubleshooting) |
| Tenant checks fail | Settings → Microsoft 365 tenant → *Test connection* names the missing permission |
| Login loop over plain HTTP | `COOKIE_SECURE` must be `false` without HTTPS |
| Disk usage | Settings → Database shows the size; enable data retention; `docker system df` |

Logs are JSON lines on stdout. Docker keeps them per container (`docker compose logs`).

### Outside health check

The digest is sent by the worker, so it cannot report that the portal or the worker is down.
`scripts/healthcheck.sh` runs from cron on the VM and checks:

- `GET /api/health/ready`: web server and database;
- `GET /api/health/collection`: worker online and the last successful run recent enough (both public,
  HTTP 503 on a problem, so any HTTP monitor can use them too).

It alerts through the Teams webhook from `.env` and/or by email to `HEALTHCHECK_EMAIL_TO` (with the SMTP
settings from `.env`): once when a problem starts, a reminder once a day, and once on recovery.

```bash
DRY_RUN=1 ./scripts/healthcheck.sh      # prints what it would send
crontab -e
*/15 * * * * cd $HOME/news-portal && ./scripts/healthcheck.sh >> $HOME/news-portal-backups/health.log 2>&1
```

Run it from another machine by setting `HEALTHCHECK_URL=http://192.168.1.50:8000`. Then it also notices
when the whole VM is down.

## 11. Security notes

- **Exposure**: serve it on the LAN or VPN only. Do not forward it from the internet. Prefer HTTPS.
- **Without sign-in** (`AUTH_MODE=none`): the proxy in front is the only access control, so the web port
  must not be reachable past it (`WEB_BIND`, firewall). See [no-sign-in.md](no-sign-in.md).
- **Secrets**: keep them in `.env` only (`chmod 600`); `.env` is git-ignored. The Teams webhook URL and the client
  secret are credentials.
- **Microsoft app registration**: read-only permissions only.
- **Readers**: enforced as read-only on the server, not just hidden in the UI.
- **Review and accepted risks**: [security-review.md](security-review.md).

## 12. Development

Local setup (Python 3.12 virtualenv, Node, a local PostgreSQL), tests and dependency updates are described in
the [README](../README.md#local-development):

```bash
cd backend && python -m pytest          # backend tests (needs PostgreSQL / pgserver)
cd frontend && npx tsc --noEmit && npx vitest run && npm run build
```

Changes go to `main` only after these pass. The VM deploys from `main`.

## Document index

| Document | Content |
|---|---|
| [user-manual.md](user-manual.md) | Short manual for everyday users: daily routine, search, assessing CVEs, filters |
| [deployment-standalone.md](deployment-standalone.md) | Installing on a Proxmox VM step by step |
| [https-standalone.md](https-standalone.md) | HTTPS with Caddy on the VM |
| [no-sign-in.md](no-sign-in.md) | Running without sign-in behind NetBird or another authenticating proxy |
| [deployment-coolify.md](deployment-coolify.md) | Deploying with Coolify |
| [backup-restore.md](backup-restore.md) | Backups, cron, off-site copies, restore and restore test |
| [notifications.md](notifications.md) | Teams / email digest and the weekly summary |
| [microsoft-tenant.md](microsoft-tenant.md) | Tenant connection, Intune, Defender, Sign in with Microsoft |
| [ai-summaries.md](ai-summaries.md) | Optional AI news summaries: data, cost, setup |
| [architecture.md](architecture.md) | Design decisions, modules, database schema |
| [security-review.md](security-review.md) | Security review and dependency audit |
| [implementation-plan.md](implementation-plan.md) | Milestones and status |

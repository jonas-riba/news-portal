# Deploying with Coolify

The application is deployed by Coolify directly from the private GitHub repository using the
**Docker Compose** build pack. Pushing to `main` triggers a deployment. No GitHub Actions are used.

```
git push origin main ──► GitHub App webhook ──► Coolify: docker compose build ──► up -d ──► healthchecks
                                                                   (pgdata volume is kept)
```

## 1. Connect GitHub to Coolify (once)

1. In Coolify: **Sources → + Add → GitHub App**. Give it a name (e.g. `github-jonas-riba`), leave the
   organization empty for a personal account, and choose **Register Now**. GitHub opens.
2. On GitHub, create the app when prompted, then **Install** it. Choose **Only select repositories**
   and select `news-portal`. Coolify can then read this private repository and receives push webhooks.
3. Back in Coolify the source shows as connected.

## 2. Create the resource

1. **Projects → (your project) → production → + New Resource → Private Repository (with GitHub App)**.
2. Select the GitHub App, the repository `news-portal` and the branch **`main`**.
3. **Build Pack: Docker Compose**. Base Directory `/`, Docker Compose Location `/docker-compose.yml`.
4. Continue. Coolify reads the compose file and lists the services `web`, `worker`, `db`.

## 3. Environment variables

Open the resource → **Environment Variables**. Coolify created entries for every `${VAR}` in the
compose file; required ones (`${VAR:?}`) block the deployment until they have a value.

| Variable | Required | Value |
| --- | --- | --- |
| `APP_SECRET_KEY` | yes | `openssl rand -hex 32` — keep it stable: changing it signs everybody out |
| `POSTGRES_PASSWORD` | yes | `openssl rand -hex 24` — only applied when the database volume is first created |
| `ADMIN_INITIAL_PASSWORD` | yes | ≥ 12 characters; creates the first admin on the very first start only. Change the password in the UI afterwards (the variable is then no longer used) |
| `ADMIN_USERNAME` | no | default `admin` |
| `POSTGRES_DB`, `POSTGRES_USER` | no | defaults `intel` / `intel` — do not change after the first deployment |
| `COOKIE_SECURE` | no | default `true`; keep it, the site is served over HTTPS |
| `LOG_LEVEL`, `WEB_CONCURRENCY`, `SCHEDULER_TIMEZONE` | no | `INFO`, `2`, `Europe/Zurich` |
| `COLLECTION_HOUR`, `COLLECTION_MINUTE` | no | daily collection time, default `6` / `0` |
| `NVD_API_KEY` | no | free key from nvd.nist.gov — raises the NVD rate limit from 5 to 50 requests / 30 s (secret) |
| `MSRC_MONTHS` | no | months of MSRC update documents kept current, default `3` |
| `TEAMS_WEBHOOK_URL` | no | Teams Workflows webhook for the digest (secret) — see [notifications.md](notifications.md) |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURITY`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_FROM` | no | email digest (password is secret) — see [notifications.md](notifications.md) |

For each secret, untick **Available during build** — the image build does not need them, and
build arguments can end up in image metadata.

## 4. Domain

**Domains → service `web`**: `https://intel.example.com:8000`

The `:8000` suffix tells Coolify's proxy the **container** port; visitors use normal HTTPS on 443.
Coolify obtains the TLS certificate. Leave `worker` and `db` without a domain. Do not add `ports:` to
the compose file — it would bypass the proxy and expose the service directly.

## 5. Automatic deployments

**General / Advanced → Auto Deploy**: enabled (default with a GitHub App source). Every push to
`main` now builds and deploys. Click **Deploy** once for the first deployment.

What happens on a deployment:

1. The image is built once (web and worker share it; the second build is served from cache).
2. `db` starts (existing volume `pgdata` is reused) and becomes healthy.
3. `web` runs `prestart`: Alembic migrations under a PostgreSQL advisory lock, then creates the
   first admin if no user exists, then starts uvicorn. It turns healthy when `/api/health/ready` answers.
4. `worker` starts after `web` is healthy, takes the scheduler leader lock and begins its heartbeat.

If a migration fails, `web` exits and never becomes healthy; the deployment shows as failed and the
database keeps its previous schema (each migration runs in its own transaction).

## 6. Verify a deployment

- `https://intel.example.com/api/health/ready` → `{"status":"ok"}`
- Sign in, open **System status**: database OK, schema revision shown, worker **Online**.
- Coolify → resource → **Logs**: JSON log lines from `web` and `worker`
  (`"migrations applied"` / `"schema up to date"`, `"became scheduler leader"`).

## 7. Roll back

Preferred, reproducible: revert on `main` and push — Coolify deploys the reverted state.

```bash
git revert <bad-commit-sha>
git push origin main
```

Coolify also lists earlier deployments under **Deployments** and can redeploy an earlier commit.
Data is never rolled back by either method: the `pgdata` volume persists. Migrations are written to
be backward-compatible (expand → contract, see `docs/architecture.md` D3), so the previous release
runs against the newer schema. If a release ever requires an incompatible schema change, its release
notes will say so and a database restore from backup is the rollback path.

## 8. Operations

- **Reset a password** (e.g. forgotten admin password): Coolify → `web` container → Terminal:
  `python -m app.cli reset-password admin` (prompts for the new password; signs out all sessions).
- **Logs**: JSON on stdout, rotated by Docker (5 × 10 MB per container).
- **Backups**: the `pgdata` volume is *not* a backup. Use `scripts/backup.sh` with `DB_CONTAINER`
  on the host (cron) — see [backup-restore.md](backup-restore.md).
- **PostgreSQL major upgrades** (17 → 18) are never automatic: the image tag is pinned to `17`;
  upgrading requires dump → new volume → restore.

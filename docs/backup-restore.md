# Backup & restore

All portal data (users, sources, news, vulnerabilities, products, matches, cyberattacks, history) lives in
the PostgreSQL volume `pgdata`. A volume is **not** a backup — it disappears with the VM, a `down -v` or a
broken disk. The scripts below create `pg_dump` archives that can be restored into any setup.

| Script | What it does |
| --- | --- |
| `scripts/backup.sh` | `pg_dump --format=custom` inside the `db` container → `$BACKUP_DIR/news-portal-YYYYMMDD-HHMMSS.dump` + `.sha256`; verifies the archive with `pg_restore --list` before keeping it; deletes dumps older than `KEEP_DAYS` |
| `scripts/restore.sh <file>` | verifies checksum and archive, asks for confirmation, **takes a safety backup**, stops web + worker, recreates the database, restores, starts web + worker (migrations run automatically) |

Settings (environment variables): `BACKUP_DIR` (default `~/news-portal-backups`, outside the repository),
`KEEP_DAYS` (default 14, `0` keeps everything), `DB_CONTAINER` (for setups that are not the standalone
compose stack, e.g. Coolify), `COMPOSE_FILE` (default `docker-compose.yml:docker-compose.standalone.yml`).

No PostgreSQL tools are needed on the host and no password is handled: the commands run inside the
`db` container, which allows local socket connections.

## Standalone VM (Proxmox)

```bash
cd ~/news-portal
./scripts/backup.sh                 # → ~/news-portal-backups/news-portal-20261208-060500.dump
ls -lh ~/news-portal-backups
```

### Daily automatic backup (cron)

Run it after the 06:00 collection, as the user that runs Docker:

```bash
crontab -e
```
```cron
30 6 * * * cd $HOME/news-portal && ./scripts/backup.sh >> $HOME/news-portal-backups/backup.log 2>&1
```

Cron reports failures via the exit code; check `backup.log` now and then (`tail ~/news-portal-backups/backup.log`).

Each successful backup is also **recorded in the portal**: Settings → Backups and the dashboard show
the time of the last one. When it is older than `BACKUP_MAX_AGE_HOURS` (default 26), the dashboard turns
red and every notification digest carries a warning until backups run again. (Nothing is shown as a
problem before the first backup is recorded.) Recording is best effort — if it fails, the dump is still
kept and the script prints a warning.

### Keep a copy off the VM

A backup on the same VM does not survive the loss of the VM. Pick at least one:

- **Proxmox Backup / vzdump** of the whole VM to a different storage (also captures the volume), and/or
- copy the dumps to another machine or NAS, e.g. a second cron line:
  `0 7 * * * rsync -a --delete $HOME/news-portal-backups/ nas:/backups/news-portal/`

Dumps contain usernames, password **hashes** and session data — store them like credentials.

### Restore

```bash
cd ~/news-portal
./scripts/restore.sh ~/news-portal-backups/news-portal-20261208-060500.dump
```

You are asked to type `restore`. The current state is backed up first (the newest file in the backup
folder), so a mistaken restore can be undone by restoring that file. Afterwards sign in again — sessions
from the backup time may still be valid, newer ones are not.

A dump from an **older** version of the portal is migrated to the current schema when web starts. A dump
from a **newer** version cannot be restored into older code: update the code first
(`./scripts/update-standalone.sh`).

### Test the restore (recommended once, and after major updates)

Restore into a throw-away copy next to the real stack. A separate directory gives a separate compose
project (own volume); `WEB_PORT` avoids the port clash:

```bash
git clone https://github.com/<owner>/news-portal.git ~/restore-test && cd ~/restore-test
cp ~/news-portal/.env . && echo "WEB_PORT=8001" >> .env
docker compose -f docker-compose.yml -f docker-compose.standalone.yml up -d --build
BACKUP_DIR=~/restore-test-backups ./scripts/restore.sh --yes ~/news-portal-backups/<file>.dump
# check http://<vm-ip>:8001 — sign in, look at news, vulnerabilities, cyberattacks — then remove it:
docker compose -f docker-compose.yml -f docker-compose.standalone.yml down -v && cd ~ && rm -rf ~/restore-test ~/restore-test-backups
```

## Coolify

- **Coolify's own database backups** are configured on Coolify *Database* resources. Depending on the
  Coolify version they may not be offered for a `db` service inside a Docker Compose application — if
  your Coolify shows a *Backups* tab for the `db` service, you can use it (S3 target recommended).
- Otherwise (recommended, works everywhere): **use the scripts on the Coolify host.** Clone the
  repository once on the host (only the scripts are used), find the database container and pass it as
  `DB_CONTAINER`:

  ```bash
  docker ps --format '{{.Names}}' | grep '^db-'        # e.g. db-abc123xyz...
  DB_CONTAINER=db-abc123xyz ./scripts/backup.sh
  ```
  Use the same cron line as above with `DB_CONTAINER=…` added. Check the name once after a redeploy —
  Coolify normally keeps it, but if it changes the backup fails loudly (non-zero exit, error in the log).

  Restore: stop the application in Coolify, start only the database again if Coolify stopped it
  (`docker start db-abc123xyz`), run `DB_CONTAINER=db-abc123xyz ./scripts/restore.sh <file>`, then
  redeploy/start the application.

## What is not in the backup

- Secrets (`.env` / Coolify environment variables): keep `APP_SECRET_KEY` and `POSTGRES_PASSWORD` in
  your password manager. Without the original `APP_SECRET_KEY` existing sessions are invalid (users just
  sign in again); everything else works.
- Logs (Docker's json-file logs, rotated).

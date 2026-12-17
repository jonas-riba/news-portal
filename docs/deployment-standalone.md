# Running on a Proxmox VM without Coolify

A temporary or alternative deployment: the same `docker-compose.yml`, started by hand, with
`docker-compose.standalone.yml` publishing the web port. Switching to Coolify later needs no code
change (see the end of this document).

## 1. Create the VM (Proxmox)

- **Ubuntu Server 24.04 LTS**, 2 vCPU, 4 GB RAM, 32 GB disk (the image build needs ~2 GB; data is small).
- Use a VM rather than an LXC container: Docker in LXC needs nesting and relaxed confinement.
- Give it a fixed IP (DHCP reservation or static), e.g. `192.168.1.50`.

## 2. Install Docker (official packages — includes Compose and BuildKit)

```bash
sudo apt update && sudo apt -y upgrade
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker $USER      # log out and in again afterwards
docker compose version             # must print v2.x
```

The distribution's `docker.io` package is not enough: the Dockerfile uses BuildKit features
(`COPY --chmod`) that need the `buildx` plugin shipped with Docker's own packages.

## 3. Get the code

The repository is public, so no credentials are needed:

```bash
git clone https://github.com/jonas-riba/news-portal.git ~/news-portal
cd ~/news-portal
```

(If the repository is made private again, add a read-only **deploy key** on GitHub —
Settings → Deploy keys — and clone via SSH with that key.)

## 4. Configure

```bash
cp .env.example .env
chmod 600 .env
sed -i "s/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=$(openssl rand -hex 24)/" .env
nano .env    # set WEB_BIND (see below); optional: notifications, tenant
```

`.env` stays on the VM only (it is git-ignored).

The portal has **no sign-in**: whoever reaches the web port can use it. `WEB_BIND` decides where the
port listens — `127.0.0.1` when a proxy on the VM (e.g. NetBird) forwards to it, or the VM's NetBird
address. The default `0.0.0.0` opens it to the whole LAN. Details and a check: [no-sign-in.md](no-sign-in.md).

## 5. Start

```bash
docker compose -f docker-compose.yml -f docker-compose.standalone.yml up -d --build
docker compose -f docker-compose.yml -f docker-compose.standalone.yml ps     # all three "healthy" after ~1 min
docker compose -f docker-compose.yml -f docker-compose.standalone.yml logs -f web worker
```

Open the portal (through NetBird, or `http://192.168.1.50:8000` with `WEB_BIND=0.0.0.0`): the dashboard
appears right away. **Settings → System status** should show database OK and the worker **Online**.
Set your name under **Settings → Your name**.

`restart: unless-stopped` brings the stack back after a VM reboot (Docker starts on boot).

## 6. Update to the latest version

```bash
cd ~/news-portal && ./scripts/update-standalone.sh
```

Pulls `main`, rebuilds, restarts. The `pgdata` volume is kept; migrations run automatically.

### Updates from the web interface (optional)

**Settings → Updates** can show the commits on GitHub that are not deployed yet and deploy them with one
click (**Update now**). It needs a small helper on the VM, installed once:

```bash
cd ~/news-portal
./scripts/update-standalone.sh            # first bring the VM to the version that has this feature
sudo ./scripts/install-updater.sh
```

How it works — the portal container gets **no** Docker socket and **no** git access:

- `install-updater.sh` creates `.updater/requests/` (writable by the portal) and `.updater/status/`
  (root-owned, mounted read-only), adds `docker-compose.updater.yml` to `COMPOSE_FILE` in `.env`, and
  installs systemd units named after the folder (`news-portal-updater.path`, `.service`,
  `news-portal-updater-check.timer`).
- **Update now** leaves an empty file `update.request`. The systemd path unit starts
  `scripts/self-update.sh` as root, which pulls `main` (git runs as the owner of the repository, with
  its credentials), runs `update-standalone.sh --no-pull` and writes the result and the log to
  `.updater/status/`. Only the file's *name* is read — nothing the web side writes reaches a shell.
- The timer looks for new commits every 30 minutes (**Check for updates** does it immediately).
- During the update the portal restarts for about a minute; the page reconnects and offers a reload.
- If the build fails, the previous version keeps running; the card shows **failed** with the log and
  still lists the commits as not deployed. Fix the cause (or push a fix) and click **Update now** again.

Anyone who can open the portal can start an update — the same people the NetBird proxy lets in. Only
commits on `main` of the configured remote are ever deployed.

Logs: `journalctl -u news-portal-updater.service`. Remove it again with
`sudo ./scripts/install-updater.sh --uninstall`. Not for Coolify — Coolify deploys new commits itself.

## 7. Security on the LAN

- The app is served over **plain HTTP**: keep port 8000 reachable from your LAN/VPN only — do not
  forward it from the internet. Optionally restrict it with `ufw allow from 192.168.1.0/24 to any port 8000`.
- **Recommended: switch to HTTPS** with the included Caddy overlay — one `.env` change, see
  [https-standalone.md](https-standalone.md). Coolify will do this for you later.

## 8. Backups

```bash
./scripts/backup.sh          # → ~/news-portal-backups/news-portal-<timestamp>.dump
```

Schedule it daily with cron, keep a copy off the VM and test a restore once — see
[backup-restore.md](backup-restore.md).

## 9. Moving to Coolify later

Either back up the database (`./scripts/backup.sh`) and restore it into the Coolify stack, or start fresh.
Then stop this stack: `docker compose -f docker-compose.yml -f docker-compose.standalone.yml down`
(add `-v` only if you are sure the data is no longer needed — it deletes the volume).

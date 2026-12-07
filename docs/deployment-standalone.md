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

## 3. Get the code (private repository → read-only deploy key)

```bash
ssh-keygen -t ed25519 -f ~/.ssh/news-portal -N "" -C "news-portal deploy key"
cat ~/.ssh/news-portal.pub
```

Add the printed public key on GitHub: repository **news-portal → Settings → Deploy keys → Add deploy
key**, read access only. Then:

```bash
cat >> ~/.ssh/config <<'EOF'
Host github-news-portal
  HostName github.com
  User git
  IdentityFile ~/.ssh/news-portal
  IdentitiesOnly yes
EOF
git clone git@github-news-portal:jonas-riba/news-portal.git ~/news-portal
cd ~/news-portal
```

## 4. Configure

```bash
cp .env.example .env
chmod 600 .env
sed -i "s/^APP_SECRET_KEY=.*/APP_SECRET_KEY=$(openssl rand -hex 32)/" .env
sed -i "s/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=$(openssl rand -hex 24)/" .env
nano .env    # set ADMIN_INITIAL_PASSWORD (min. 12 characters); remove the COOKIE_SECURE=true line
```

`.env` stays on the VM only (it is git-ignored). Over plain HTTP, `COOKIE_SECURE` must be `false` —
the standalone overlay defaults to `false`, but a `COOKIE_SECURE=true` line in `.env` overrides it.

## 5. Start

```bash
docker compose -f docker-compose.yml -f docker-compose.standalone.yml up -d --build
docker compose -f docker-compose.yml -f docker-compose.standalone.yml ps     # all three "healthy" after ~1 min
docker compose -f docker-compose.yml -f docker-compose.standalone.yml logs -f web worker
```

Open `http://192.168.1.50:8000`, sign in as `admin` with `ADMIN_INITIAL_PASSWORD`, then change the
password (account menu → Change password). **System status** should show database OK and the worker
**Online**.

`restart: unless-stopped` brings the stack back after a VM reboot (Docker starts on boot).

## 6. Update to the latest version

```bash
cd ~/news-portal && ./scripts/update-standalone.sh
```

Pulls `main`, rebuilds, restarts. The `pgdata` volume is kept; migrations run automatically.

## 7. Security on the LAN

- The app is served over **plain HTTP**: keep port 8000 reachable from your LAN/VPN only — do not
  forward it from the internet. Optionally restrict it with `ufw allow from 192.168.1.0/24 to any port 8000`.
- For HTTPS without Coolify, put a reverse proxy (e.g. Caddy, or an existing one) in front and set
  `COOKIE_SECURE=true`. Coolify will do this for you later.

## 8. Backups (until M8)

```bash
docker compose -f docker-compose.yml -f docker-compose.standalone.yml exec -T db \
  pg_dump -U intel -Fc intel > ~/intel-$(date +%F).dump
```

Copy dumps off the VM (or rely on Proxmox VM backups to a separate storage, which also capture the
volume). Proper backup/restore scripts follow in M8.

## 9. Moving to Coolify later

Either export the database (`pg_dump` above) and restore it into the Coolify stack, or start fresh.
Then stop this stack: `docker compose -f docker-compose.yml -f docker-compose.standalone.yml down`
(add `-v` only if you are sure the data is no longer needed — it deletes the volume).

# HTTPS on the standalone VM (Caddy)

Without HTTPS, the session cookie and your password cross the network unencrypted. On the standalone
VM, `docker-compose.https.yml` puts [Caddy](https://caddyserver.com) in front of the portal:

- Caddy listens on 443 (and 80, which only redirects to https); the portal's port 8000 is no longer
  published.
- `COOKIE_SECURE=true` is set automatically, and the portal sends HSTS.
- Certificates are renewed automatically.

## 1. Choose the certificate type

| Situation | `SITE_ADDRESS` | `CADDY_TLS` | What browsers need |
| --- | --- | --- | --- |
| LAN only (typical) | the name or IP you type in the browser, e.g. `portal.lan` or `192.168.1.50` | `internal` (default) | Trust Caddy's root certificate once (step 3) |
| Public DNS name that points to the VM, with ports 80/443 reachable from the internet | `portal.example.com` | your email address (Let's Encrypt) | Nothing |

With `internal`, Caddy runs its own small certificate authority. The certificate is real TLS (encrypted,
and tamper-proof once the root is trusted); it is only "unknown" to browsers until you import the root.

## 2. Switch the VM to HTTPS

**The quick way:** one script does the steps below, checks that HTTPS answers and restores the previous
`.env` if it does not:

```bash
cd ~/news-portal
./scripts/enable-https.sh 192.168.1.50                       # internal CA (LAN)
./scripts/enable-https.sh portal.example.ch you@example.ch   # public Let's Encrypt certificate
./scripts/enable-https.sh --disable                          # back to plain HTTP
```

With `internal` it also writes `portal-root.crt` for step 3. To do it by hand:

```bash
cd ~/news-portal
nano .env
```
Add:
```ini
COMPOSE_FILE=docker-compose.yml:docker-compose.https.yml
SITE_ADDRESS=192.168.1.50          # or portal.lan — exactly what you type in the browser
CADDY_TLS=internal
```
Remove a `COOKIE_SECURE=false` line if there is one. Then:

```bash
./scripts/update-standalone.sh     # prints "update: using docker-compose.yml:docker-compose.https.yml"
docker compose ps                  # caddy, web, worker, db running
```

From now on `update-standalone.sh`, `backup.sh` and `restore.sh` read `COMPOSE_FILE` from `.env`
automatically. Plain `docker compose …` commands do too (Compose reads `.env` itself).

Open the firewall if you use `ufw`: `sudo ufw allow from 192.168.1.0/24 to any port 443 proto tcp`
(and 80 for the redirect). Close 8000 — it is not published any more.

## 3. Trust Caddy's root certificate (only with `internal`)

Copy the root certificate out of the container:

```bash
docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt ./portal-root.crt
```

Import it on each client that opens the portal:

- **Windows**: double-click `portal-root.crt` → *Install Certificate* → *Local Machine* →
  *Trusted Root Certification Authorities*. For many PCs, distribute it with Intune (*Devices →
  Configuration → Trusted certificate* profile) — the cleanest option in a Microsoft environment.
- **macOS**: Keychain Access → System → import → *Always Trust*.
- **Firefox** uses its own store unless `security.enterprise_roots.enabled` is on (default on Windows
  with enterprise policies).

The root lives in the `caddy_data` volume and stays the same across updates. Deleting that volume
creates a new root, which then has to be imported again.

## 4. Check

- `https://192.168.1.50` shows the login page with a valid lock symbol.
- `http://192.168.1.50` redirects to https.
- `http://192.168.1.50:8000` no longer answers.

## Back to plain HTTP

Remove the `COMPOSE_FILE` line from `.env` (or set it to
`docker-compose.yml:docker-compose.standalone.yml`) and run `./scripts/update-standalone.sh`. The Caddy
container is removed (`--remove-orphans`).

## Notes

- The Caddyfile is `config/Caddyfile`; it proxies everything to `web:8000`. Caddy passes the original
  `Host` header and sets `X-Forwarded-For` / `X-Forwarded-Proto`, which the portal's login origin check and
  uvicorn's proxy-header handling use.
- Coolify does all of this itself (Traefik + Let's Encrypt). Do not use this overlay with Coolify.

#!/bin/sh
# Switch the standalone VM to HTTPS with Caddy (docs/https-standalone.md) — or back to plain HTTP.
#
#   ./scripts/enable-https.sh 192.168.1.50              LAN: Caddy's own certificate authority ("internal")
#   ./scripts/enable-https.sh portal.lan                 same, with a LAN host name
#   ./scripts/enable-https.sh portal.example.com you@example.com   public name: Let's Encrypt certificate
#   ./scripts/enable-https.sh --disable                  back to plain HTTP on port 8000
#
# What it does:
#   1. saves a copy of .env (.env.before-https-<time>);
#   2. validates config/Caddyfile with Caddy itself before anything changes;
#   3. sets COMPOSE_FILE, SITE_ADDRESS and CADDY_TLS in .env and removes COOKIE_SECURE=false;
#   4. runs ./scripts/update-standalone.sh and checks that https answers;
#   5. with "internal": copies Caddy's root certificate to ./portal-root.crt for import on the clients.
# On a failure in steps 2–4 the previous .env is restored.
set -eu

cd "$(dirname "$0")/.."
[ -f .env ] || { echo "enable-https: .env not found — run this in the portal directory on the VM" >&2; exit 1; }

# Replace (or add) KEY=VALUE in .env without touching other lines.
set_env() {
  tmp="$(mktemp)"
  grep -v "^$1=" .env > "$tmp" || true
  printf '%s=%s\n' "$1" "$2" >> "$tmp"
  cat "$tmp" > .env
  rm -f "$tmp"
}
drop_env() { # remove KEY=VALUE lines (exact value) or all KEY= lines when no value is given
  tmp="$(mktemp)"
  if [ $# -eq 2 ]; then grep -v "^$1=$2\$" .env > "$tmp" || true; else grep -v "^$1=" .env > "$tmp" || true; fi
  cat "$tmp" > .env
  rm -f "$tmp"
}

if [ "${1:-}" = "--disable" ]; then
  cp -p .env ".env.before-http-$(date +%Y%m%d-%H%M%S)"
  drop_env COMPOSE_FILE
  set_env COOKIE_SECURE false
  ./scripts/update-standalone.sh
  echo "enable-https: back on plain HTTP — open http://<vm-ip>:${WEB_PORT:-8000}"
  exit 0
fi

site="${1:-}"
tls="${2:-internal}"
if [ -z "$site" ]; then
  sed -n '2,7p' "$0" | sed 's/^# \{0,1\}//'
  exit 2
fi
case "$site" in
  *[!A-Za-z0-9.:-]* | -*) echo "enable-https: '$site' is not a host name or IP address" >&2; exit 2 ;;
esac
case "$tls" in
  internal) ;;
  *@*.*) case "$tls" in *[!A-Za-z0-9._%+@-]*) echo "enable-https: '$tls' is not an email address" >&2; exit 2 ;; esac ;;
  *) echo "enable-https: second argument must be an email address (Let's Encrypt) or 'internal'" >&2; exit 2 ;;
esac

backup=".env.before-https-$(date +%Y%m%d-%H%M%S)"
cp -p .env "$backup"
restore() {
  cp -p "$backup" .env
  echo "enable-https: FAILED — previous .env restored ($backup). Running the old configuration again…" >&2
  ./scripts/update-standalone.sh >/dev/null 2>&1 || true
}

echo "enable-https: validating config/Caddyfile for $site ($tls)…"
if ! docker run --rm -e SITE_ADDRESS="$site" -e CADDY_TLS="$tls" \
  -v "$PWD/config/Caddyfile:/etc/caddy/Caddyfile:ro" caddy:2-alpine \
  caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile; then
  rm -f "$backup"
  echo "enable-https: the Caddyfile is not valid for these values — nothing was changed" >&2
  exit 1
fi

set_env COMPOSE_FILE docker-compose.yml:docker-compose.https.yml
set_env SITE_ADDRESS "$site"
set_env CADDY_TLS "$tls"
drop_env COOKIE_SECURE false

if ! ./scripts/update-standalone.sh; then
  restore
  exit 1
fi

echo "enable-https: waiting for https://$site …"
ok=0
for _ in 1 2 3 4 5 6 7 8 9 10 11 12; do
  # -k: with "internal" this machine does not trust Caddy's root yet; this only checks that TLS answers.
  if curl -sk -m 5 -o /dev/null -w '%{http_code}' --resolve "$site:443:127.0.0.1" "https://$site/api/health/ready" |
    grep -q 200; then
    ok=1
    break
  fi
  sleep 5
done
if [ "$ok" != 1 ]; then
  echo "enable-https: https://$site does not answer — see: docker compose logs --tail 50 caddy" >&2
  restore
  exit 1
fi

echo "enable-https: HTTPS is on: https://$site  (http:// redirects; port 8000 is closed)"
if [ "$tls" = "internal" ]; then
  if docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt ./portal-root.crt >/dev/null 2>&1; then
    chmod 644 ./portal-root.crt
    echo "enable-https: root certificate saved to ./portal-root.crt — import it once on each client"
    echo "              (Windows: Trusted Root Certification Authorities; see docs/https-standalone.md, step 3)"
  else
    echo "enable-https: copy the root certificate later with:" >&2
    echo "  docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt ./portal-root.crt" >&2
  fi
fi
echo "enable-https: previous .env kept as $backup (contains secrets — delete it when all is well)"

#!/bin/sh
# Outside check of the portal, for cron on the VM. It alerts even when the portal itself is down, because
# every in-portal alert comes from the worker: if the worker or the whole stack stops, nobody would know.
#
#   */15 * * * * cd $HOME/news-portal && ./scripts/healthcheck.sh >> $HOME/news-portal-backups/health.log 2>&1
#
# Checks (via the web container, so no URL or certificate setup is needed):
#   - the web app answers and reaches the database          /api/health/ready
#   - the worker is online and the last successful run is recent   /api/health/collection
#
# Alerts go to the Teams webhook (TEAMS_WEBHOOK_URL) and/or by email to HEALTHCHECK_EMAIL_TO, using the
# SMTP_* settings, all read from .env. One message when a problem starts, one reminder a day while it lasts
# and one when it is resolved — never one every 15 minutes.
#
# Settings (environment variables, or the same names in .env):
#   HEALTHCHECK_EMAIL_TO   recipient(s) for email alerts, comma-separated (optional)
#   HEALTHCHECK_URL        check this base URL with curl instead of the web container,
#                          e.g. https://portal.example.ch (Coolify or another host)
#   HEALTHCHECK_STATE      state file              default: $HOME/.news-portal-health
#   DRY_RUN=1              print the alert instead of sending it (for testing)
# Exit code: 0 healthy, 1 problem (cron can mail the output as well).
set -u

cd "$(dirname "$0")/.."

# Read KEY from the environment, else from .env (last occurrence wins; surrounding quotes removed).
# .env is parsed, never sourced: values may contain characters the shell would interpret.
conf() {
  eval "val=\${$1:-}"
  if [ -z "$val" ] && [ -f .env ]; then
    val="$(sed -n "s/^$1=//p" .env | tail -n 1 | tr -d '\r')"
    val="$(printf '%s' "$val" | sed -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'\$/\1/")"
  fi
  printf '%s' "$val"
}

env_compose="$(conf COMPOSE_FILE)"
export COMPOSE_FILE="${env_compose:-docker-compose.yml:docker-compose.standalone.yml}"
STATE="${HEALTHCHECK_STATE:-$HOME/.news-portal-health}"
BASE_URL="$(conf HEALTHCHECK_URL)"

# GET a path; prints "<http status> <body>". Status 000 = no answer at all.
fetch() {
  if [ -n "$BASE_URL" ]; then
    out="$(curl -sS -m 15 -w '\n%{http_code}' "${BASE_URL%/}$1" 2>/dev/null)" || out="$(printf '\n000')"
  else
    out="$(docker compose exec -T web python -c "
import sys, urllib.request, urllib.error
try:
    r = urllib.request.urlopen('http://127.0.0.1:8000$1', timeout=10)
    body, code = r.read().decode(), r.status
except urllib.error.HTTPError as e:
    body, code = e.read().decode(), e.code
print(body); print(code)
" 2>/dev/null)" || out="$(printf '\n000')"
  fi
  code="$(printf '%s' "$out" | tail -n 1)"
  body="$(printf '%s' "$out" | sed '$d')"
  printf '%s %s' "$code" "$body"
}

problem=""
ready="$(fetch /api/health/ready)"
case "$ready" in
  200*) ;;
  000*) problem="The portal web app does not answer (container stopped or crashed?)." ;;
  *) problem="The portal web app answers, but not ready: HTTP ${ready%% *} (database down?)." ;;
esac
if [ -z "$problem" ]; then
  coll="$(fetch /api/health/collection)"
  case "$coll" in
    200*) ;;
    *)
      # the problems list as plain text: "worker offline: …; no successful collection run for 30 hours"
      detail="$(printf '%s' "${coll#* }" | sed -n 's/.*"problems": *\[\([^]]*\)\].*/\1/p' | sed -e 's/", *"/; /g' -e 's/"//g')"
      problem="Collection problem: ${detail:-HTTP ${coll%% *}}"
      ;;
  esac
fi

now="$(date +%s)"
today="$(date +%Y-%m-%d)"
host="$(hostname 2>/dev/null || echo vm)"
prev_status="ok"
prev_day=""
if [ -f "$STATE" ]; then
  prev_status="$(sed -n 1p "$STATE")"
  prev_day="$(sed -n 2p "$STATE")"
fi

json_escape() { printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'; }

send() { # $1 = subject, $2 = text
  if [ "${DRY_RUN:-0}" = "1" ]; then
    echo "DRY RUN alert: $1 — $2"
    return 0
  fi
  sent=0
  hook="$(conf TEAMS_WEBHOOK_URL)"
  if [ -n "$hook" ]; then
    payload="{\"type\":\"message\",\"attachments\":[{\"contentType\":\"application/vnd.microsoft.card.adaptive\",\"content\":{\"\$schema\":\"http://adaptivecards.io/schemas/adaptive-card.json\",\"type\":\"AdaptiveCard\",\"version\":\"1.4\",\"body\":[{\"type\":\"TextBlock\",\"text\":\"$(json_escape "$1")\",\"weight\":\"Bolder\",\"wrap\":true},{\"type\":\"TextBlock\",\"text\":\"$(json_escape "$2")\",\"wrap\":true}]}}]}"
    if curl -sS -m 20 -o /dev/null -f -H 'Content-Type: application/json' -d "$payload" "$hook"; then
      sent=1
    else
      echo "Teams alert failed" >&2
    fi
  fi
  to="$(conf HEALTHCHECK_EMAIL_TO)"
  smtp_host="$(conf SMTP_HOST)"
  if [ -n "$to" ] && [ -n "$smtp_host" ]; then
    port="$(conf SMTP_PORT)"
    from="$(conf SMTP_FROM)"
    user="$(conf SMTP_USERNAME)"
    security="$(conf SMTP_SECURITY)"
    if [ "$security" = "ssl" ]; then url="smtps://$smtp_host:${port:-465}"; else url="smtp://$smtp_host:${port:-587}"; fi
    rcpts=""
    for r in $(printf '%s' "$to" | tr ',' ' '); do rcpts="$rcpts --mail-rcpt $r"; done
    # shellcheck disable=SC2086 # word splitting of $rcpts is intended
    if printf 'From: %s\r\nTo: %s\r\nSubject: %s\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s\r\n' \
      "$from" "$to" "$1" "$2" |
      curl -sS -m 30 --url "$url" --ssl-reqd --mail-from "$from" $rcpts \
        ${user:+--user "$user:$(conf SMTP_PASSWORD)"} --upload-file -; then
      sent=1
    else
      echo "email alert failed" >&2
    fi
  fi
  if [ "$sent" = "0" ]; then
    echo "no alert channel worked (set TEAMS_WEBHOOK_URL and/or HEALTHCHECK_EMAIL_TO + SMTP_*): $1 — $2" >&2
  fi
}

umask 077
stamp="$(date '+%Y-%m-%d %H:%M')"
if [ -n "$problem" ]; then
  echo "$stamp PROBLEM $problem"
  if [ "$prev_status" != "problem" ] || [ "$prev_day" != "$today" ]; then
    if [ "$prev_status" = "problem" ]; then subject="Portal still has a problem ($host)"; else subject="Portal problem ($host)"; fi
    send "$subject" "$problem Check: docker compose ps; docker compose logs --tail 100 web worker"
  fi
  printf 'problem\n%s\n%s\n' "$today" "$now" > "$STATE"
  exit 1
fi
echo "$stamp ok"
if [ "$prev_status" = "problem" ]; then
  send "Portal OK again ($host)" "The Microsoft Intelligence Portal is healthy again."
fi
printf 'ok\n%s\n%s\n' "$today" "$now" > "$STATE"
exit 0

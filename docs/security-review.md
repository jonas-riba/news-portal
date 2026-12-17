# Security review (M9)

Review date: 2026-12-08 · Scope: backend, frontend, collectors, deployment files, dependencies.
Repeat after larger changes and at least every few months (dependency audit: monthly).

## Dependency audit

| Check | Command | Result 2026-12-08 |
| --- | --- | --- |
| Python (locked, hashed) | `pip-audit -r backend/requirements.lock --disable-pip --no-deps` | no known vulnerabilities |
| JavaScript | `cd frontend && npm audit` | 0 vulnerabilities |
| Base images | `python:3.12-slim`, `node:22-alpine` (build only), `postgres:17-alpine` | rebuilt on every deploy; `docker compose build --pull` picks up OS patches |

## Threat model in short

Single-tenant team portal **without sign-in**: access control is the network path in front of it (NetBird,
VPN, firewall, `WEB_BIND`). Assets: the product inventory (reveals the software estate), assessments, the
collected data. Attack surface: the API for anyone who reaches the port, other websites driving a user's
browser (cross-site requests), and **third-party content** pulled daily
from ~17 external sources (feeds, MSRC, NVD, KEV, HIBP, ransomware.live) — that content is untrusted.

## Controls (verified by tests unless noted)

| Area | Control | Where / test |
| --- | --- | --- |
| Access | No accounts in the portal; the proxy / network in front decides who reaches it. Standalone: `WEB_BIND` limits the listening address | [no-sign-in.md](no-sign-in.md) (operator check) |
| Cross-site requests | Every state-changing `/api/` request needs `X-Portal-Request: 1` (forces a CORS pre-flight; forms cannot send it), `Sec-Fetch-Site` same-origin/none when sent, and a matching `Origin` — enumerated from the OpenAPI schema so new routes are covered automatically | `app/api/deps.py`, `test_hardening.py::test_every_change_route_refuses_other_websites` |
| Headers | CSP (`script-src 'self'`; `style-src` needs `'unsafe-inline'` for Radix positioning), `X-Frame-Options: DENY`, `nosniff`, Referrer-Policy, Permissions-Policy, HSTS when served over HTTPS | `app/main.py`, `test_web.py` |
| XSS from feeds | Third-party text is stored as plain text (HTML → text) and rendered by React (escaped); no `dangerouslySetInnerHTML` | code review |
| Malicious links in feeds | Only absolute `http(s)` URLs are stored (articles, incidents, references, patch links); the UI also passes every data link through `safeHref`; external links use `rel="noreferrer noopener"` | `test_hardening.py` (`javascript:`, `data:`, relative) |
| Outbound requests | https only — enforced for **every** request including each redirect hop (max 5); timeouts, size caps (25 MB, 96 MB for MSRC), per-host rate limit, retries with backoff | `app/collectors/http.py`, `test_hardening.py`, `test_fetcher.py` |
| Source URLs (SSRF) | Anyone with access can add sources; URLs must be `https://`. Requests to internal hosts are not blocked — acceptable while only trusted people reach the portal | accepted risk |
| SQL injection | SQLAlchemy expressions / bound parameters only; `ILIKE` patterns are parameters | code review |
| Secrets | Only in `.env` (git-ignored) / Coolify variables; `${VAR:?}` makes missing secrets fail the deploy; `SecretStr` keeps them out of logs and reprs; no secrets in the image | `.gitignore`, `docker-compose.yml` |
| Container | Non-root user (uid 10001), no published DB port, `init`, healthchecks, log rotation | `Dockerfile`, `docker-compose.yml` |
| Supply chain | Hash-locked Python requirements (`--require-hashes`), `npm ci` from lockfile, no GitHub Actions | `Dockerfile` |
| Notifications | Teams webhook URL and SMTP password only from the environment (`SecretStr`), never returned by the API or logged (errors show status codes only); webhook must be https; SMTP uses STARTTLS/SSL with certificate verification; feed titles HTML-escaped in emails, Markdown-neutralised in Teams cards | `test_notifications.py` |
| API docs | `/api/docs` and `/api/openapi.json` are disabled when `APP_ENV=production` | `app/main.py` |
| Data honesty | Ransomware entries are always labelled *claimed / unverified*; vulnerability matches show their confidence and reasons; KEV status shown independently of CVSS | UI + `test_incidents.py`, `test_vulns.py` |

## Accepted risks / recommendations

- **No sign-in, no audit of who changed what.** Everyone who reaches the portal can change everything;
  the CVE history records what changed when, not by whom. Acceptable for a small trusted team behind
  NetBird. Never expose the port beyond the proxy; the operator verifies this (no-sign-in.md, step 3).
- **Plain HTTP on the standalone VM** is fine when only reached through NetBird (encrypted tunnel);
  otherwise use the Caddy overlay ([https-standalone.md](https-standalone.md)).
- **Backups contain the inventory and assessments** — keep them confidential (see
  [backup-restore.md](backup-restore.md)).
- **Third-party claims**: ransomware leak-site data is published by criminals and can be false; the UI
  says so on every entry and on the page.

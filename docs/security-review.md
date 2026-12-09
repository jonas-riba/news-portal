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

Single-tenant, admin-only portal. Assets: the admin account, the product inventory (reveals the software
estate), the collected data. Attack surface: the login and API, and **third-party content** pulled daily
from ~17 external sources (feeds, MSRC, NVD, KEV, HIBP, ransomware.live) — that content is untrusted.

## Controls (verified by tests unless noted)

| Area | Control | Where / test |
| --- | --- | --- |
| Authentication | Argon2id hashes, minimum password length, session tokens stored as HMAC only, idle + absolute expiry, other sessions revoked on password change, all on CLI reset | `app/core/security.py`, `test_auth.py` |
| Brute force | Login throttling per username and per IP, generic error message | `test_auth.py` |
| Authorisation | Every `/api/*` operation except health and login requires a session — enumerated from the OpenAPI schema so new routes are covered automatically | `test_hardening.py::test_every_api_route_requires_a_session` |
| CSRF | `X-CSRF-Token` header bound to the session on every state-changing request, Origin check on login (login CSRF), `SameSite=Lax` cookie | `test_auth.py`, `test_hardening.py` |
| Cookies | `HttpOnly`, `Secure` (default in production; `false` only in the LAN standalone overlay), `SameSite=Lax` | `app/api/routes/auth.py` |
| Headers | CSP (`script-src 'self'`; `style-src` needs `'unsafe-inline'` for Radix positioning), `X-Frame-Options: DENY`, `nosniff`, Referrer-Policy, Permissions-Policy, HSTS when served over HTTPS | `app/main.py`, `test_web.py` |
| XSS from feeds | Third-party text is stored as plain text (HTML → text) and rendered by React (escaped); no `dangerouslySetInnerHTML` | code review |
| Malicious links in feeds | Only absolute `http(s)` URLs are stored (articles, incidents, references, patch links); the UI also passes every data link through `safeHref`; external links use `rel="noreferrer noopener"` | `test_hardening.py` (`javascript:`, `data:`, relative) |
| Outbound requests | https only — enforced for **every** request including each redirect hop (max 5); timeouts, size caps (25 MB, 96 MB for MSRC), per-host rate limit, retries with backoff | `app/collectors/http.py`, `test_hardening.py`, `test_fetcher.py` |
| Source URLs (SSRF) | Only the admin can add sources; URLs must be `https://`. Requests to internal hosts are not blocked — acceptable for a single-admin tool, revisit if more users get write access | accepted risk |
| SQL injection | SQLAlchemy expressions / bound parameters only; `ILIKE` patterns are parameters | code review |
| Secrets | Only in `.env` (git-ignored) / Coolify variables; `${VAR:?}` makes missing secrets fail the deploy; `SecretStr` keeps them out of logs and reprs; no secrets in the image | `.gitignore`, `docker-compose.yml` |
| Container | Non-root user (uid 10001), no published DB port, `init`, healthchecks, log rotation | `Dockerfile`, `docker-compose.yml` |
| Supply chain | Hash-locked Python requirements (`--require-hashes`), `npm ci` from lockfile, no GitHub Actions | `Dockerfile` |
| Notifications | Teams webhook URL and SMTP password only from the environment (`SecretStr`), never returned by the API or logged (errors show status codes only); webhook must be https; SMTP uses STARTTLS/SSL with certificate verification; feed titles HTML-escaped in emails, Markdown-neutralised in Teams cards | `test_notifications.py` |
| API docs | `/api/docs` and `/api/openapi.json` are disabled when `APP_ENV=production` | `app/main.py` |
| Data honesty | Ransomware entries are always labelled *claimed / unverified*; vulnerability matches show their confidence and reasons; KEV status shown independently of CVSS | UI + `test_incidents.py`, `test_vulns.py` |

## Accepted risks / recommendations

- **LAN standalone mode serves plain HTTP** (cookies not `Secure`). Fine on a trusted LAN; never forward
  the port to the internet — put Coolify/Traefik or another TLS proxy in front first.
- **No MFA.** Mitigated by throttling and strong passwords; if the portal is ever reachable from the
  internet, add an identity-aware proxy (e.g. Cloudflare Access, Authentik) in front.
- **Backups contain password hashes and session data** — store them like credentials (see
  [backup-restore.md](backup-restore.md)).
- **Third-party claims**: ransomware leak-site data is published by criminals and can be false; the UI
  says so on every entry and on the page.

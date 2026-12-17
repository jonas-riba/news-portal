# Access without sign-in (behind NetBird or another authenticating proxy)

The portal has **no sign-in and no user accounts**. Who may use it is decided in front of it — for
example by a NetBird proxy, where only your NetBird users and peers get through. Everyone who reaches
the portal can use all of it: read, triage CVEs, edit products and sources, change settings.

## What this means

- There is no login page, no administrator account and no password. Nothing to set up.
- Read marks, bookmarks and saved views are **shared** by everyone.
- **Your name** (Settings → *Your name*) is remembered per browser. It is used for *Me* when you assign
  a CVE, for *My items* on the Security page and for *assigned to you* on the dashboard. The CVE owner is
  just a name, so colleagues enter their own names in their own browsers.
- Changes are not recorded with a person ("changed by"); the CVE history still shows what changed when.
- Other websites still cannot make changes through your browser: every change request must carry a header
  that only the portal's own pages send, and requests from another origin are refused.

## Setup (standalone on the VM)

1. In `.env` (in the portal folder, e.g. `~/news-portal/.env`), make the web port reachable only for the
   proxy:

   ```bash
   WEB_BIND=127.0.0.1          # the NetBird proxy / NetBird client runs on this VM
   # WEB_BIND=100.x.y.z        # or: the VM's NetBird address (`netbird status` shows it)
   ```

2. Apply: `./scripts/update-standalone.sh`.
3. Check from another machine on the LAN, *not* through NetBird: `curl -m 5 http://<vm-lan-ip>:8000/`
   must fail. If it answers, the port is still open to the LAN: fix `WEB_BIND` or the firewall
   (for example `ufw deny 8000` and allow only the NetBird interface `wt0`).
4. Open the portal through the NetBird proxy: the dashboard appears right away. Set your name in Settings.

With the Caddy HTTPS overlay (`docker-compose.https.yml`) Caddy publishes ports 80/443 instead and
`WEB_BIND` does not apply: restrict those ports to the proxy with the firewall.

Variables of older versions (`APP_SECRET_KEY`, `ADMIN_USERNAME`, `ADMIN_INITIAL_PASSWORD`, `AUTH_MODE`,
`COOKIE_SECURE`, `SESSION_*`, `LOGIN_*`, `ENTRA_*`) are ignored now; you can delete them from `.env`.

## Upgrading from a version with accounts

The update removes the account tables. Read marks and bookmarks of all former users are merged (read or
bookmarked by anyone stays so). Saved views are kept; if two users had a view with the same page and name,
the older one is kept.

## Why the port binding matters

Anyone who can reach the web port can use the whole portal, including settings and sources. The proxy is
the only access control, so it must be the only way in.

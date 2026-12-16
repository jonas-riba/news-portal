# Running without sign-in (behind NetBird or another authenticating proxy)

If access to the portal is already controlled in front of it — for example by a NetBird proxy, where only
your NetBird users and peers get through — the portal's own sign-in is redundant. `AUTH_MODE=none`
switches it off.

## What changes

- There is no sign-in page. Every visitor works as the built-in **administrator** (`ADMIN_USERNAME`).
- The account menu shows *Working as admin* and has no *Sign out* or *Change password*.
- `ADMIN_INITIAL_PASSWORD` is no longer needed. On an empty database the administrator is created without
  a password; an existing administrator keeps its password, which only matters if you switch back.
- Everything else stays as it is, including the protection against forged requests (CSRF). The browser
  still gets a session cookie automatically, so another website cannot make changes through it.
- Read marks, bookmarks, saved views and *My items* are shared, because everyone uses the same account.
  The CVE owner field is free text, so enter real names there.
- Readers and *Sign in with Microsoft* do not apply in this mode.

## Setup (standalone on the VM)

1. In `.env`:

   ```bash
   AUTH_MODE=none
   # Only the proxy may reach the portal. Pick ONE:
   WEB_BIND=127.0.0.1          # the NetBird proxy / NetBird client runs on this VM
   # WEB_BIND=100.x.y.z        # the VM's NetBird address (`netbird status` shows it)
   ```

   If the proxy forwards to the portal over HTTPS or the browser sees HTTPS, you can keep
   `COOKIE_SECURE=true`. For a plain-HTTP hop that the browser also sees as HTTP, set it to `false`.

2. Apply: `./scripts/update-standalone.sh` (or `docker compose up -d`).
3. Check from another machine on the LAN, *not* through NetBird: `curl -m 5 http://<vm-lan-ip>:8000/`
   must fail. If it answers, the port is still open to the LAN; fix `WEB_BIND` or the firewall
   (for example `ufw deny 8000` and allow only the NetBird interface `wt0`).
4. Open the portal through the NetBird proxy: the dashboard appears right away.

The web container logs a warning at every start while `AUTH_MODE=none` is set, as a reminder.

With the Caddy HTTPS overlay (`docker-compose.https.yml`) Caddy publishes ports 80/443 instead, and
`WEB_BIND` does not apply. Restrict those ports to the proxy with the firewall.

## Switching back

Set `AUTH_MODE=login` (or remove the line) and restart. If the administrator was created without a
password, give it one first:

```bash
docker compose exec web python -m app.cli reset-password admin
```

## Why the port binding matters

With `AUTH_MODE=none` anyone who can reach the web port is an administrator: they can change settings
and sources and read everything. The proxy is your only access control, so it must be the only way in.

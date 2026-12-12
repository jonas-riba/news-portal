# Notifications (Microsoft Teams and email)

After every collection run (the scheduled runs at 06:00, 12:00 and 17:00 and manual runs) the worker sends a **digest of what is
new since the previous message**. Nothing is sent when nothing is new; a failed or partial run is always
reported. Items are never repeated: each digest covers the window since the last successful delivery.
Standing problems (a source that keeps failing, an old backup, the worker's warnings) are reported once a
day, not after every run; a new problem is reported at once.

The digest cannot tell you that the portal itself is down. For that, run `scripts/healthcheck.sh` from
cron ([setup-guide.md → Outside health check](setup-guide.md#outside-health-check)).

| Section | Contains |
| --- | --- |
| Vulnerabilities | CVEs matched to your products (confirmed / potential), **exploited, in CISA KEV or critical**, not marked as patched / not affected / risk accepted — newly matched or newly escalated in the window |
| Important news | articles with importance *high* or *critical* collected in the window (published within 14 days) |
| Cyberattacks | entries collected in the window — CH/DE/AT only (default), all, or none |

Each section shows at most 15 items plus "… and N more". Links point to the original article / advisory,
and for CVEs to the portal (if a portal address is set).

## 1. Microsoft Teams

1. In Teams, open the channel → **⋯** → **Workflows** → template **"Post to a channel when a webhook
   request is received"** → choose team and channel → **Add workflow**.
2. Copy the URL shown at the end. It contains a signature — anyone who has it can post to the channel,
   so treat it like a password.
3. Put it into the environment: `TEAMS_WEBHOOK_URL=https://…` in `.env` on the VM
   (`./scripts/update-standalone.sh`, or `docker compose … up -d`) or as a Coolify variable (secret,
   not available during build) and redeploy.

The old Office 365 "Incoming Webhook" connectors are retired by Microsoft; use Workflows.

## 2. Email (SMTP)

| Variable | Example |
| --- | --- |
| `SMTP_HOST` | `smtp.office365.com` |
| `SMTP_PORT` | `587` (starttls) or `465` (ssl) |
| `SMTP_SECURITY` | `starttls` (default), `ssl` or `none` |
| `SMTP_USERNAME` / `SMTP_PASSWORD` | the sending account (secret) |
| `SMTP_FROM` | `portal@example.com` |

Microsoft 365 requires SMTP AUTH to be enabled for the sending mailbox (it is off by default for new
tenants). An SMTP relay of your mail provider or your NAS works as well.

## 3. Switch it on

**Settings → Notifications**: channels whose variables are set show *configured*. Switch on Teams and/or
Email, add recipients, optionally the portal address (e.g. `http://192.168.1.50:8000`) for links, choose
the content and **Save**. **Send test message** checks delivery immediately; **What would be sent now?**
shows the pending digest without sending it.

The result of the last digest (sent / skipped / error per channel) is shown in the card. If a channel
fails, the window is not advanced, so the next run sends the missed items.

## 4. Weekly management summary

Besides the per-run digest, the portal can send a **weekly summary** on a chosen weekday over the same
channels: new relevant vulnerabilities by severity, what was decided, what is due in the next 7 days, the
top open risks, the latest Patch Tuesday, cyberattacks in DACH, tenant incidents, important news and the
health of the collection runs and backups — each with a short plain-language headline.

Switch on **Weekly management summary** in Settings → Notifications and choose the day. It is sent by the
first collection run on or after that day (once per calendar week). **Send summary now** sends it
immediately. The same content is always available as a printable page under **Weekly Report**
(`/report`, *Print / save as PDF*), including previous weeks.

"""Delivery: Microsoft Teams (Workflows webhook, Adaptive Card) and email (SMTP)."""

from __future__ import annotations

import html
import smtplib
import ssl
from email.message import EmailMessage
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

from app.collectors.http import USER_AGENT
from app.config import Settings
from app.news.text import is_web_url
from app.notify.digest import Digest

SEVERITY = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"}


class DeliveryError(Exception):
    pass


# --- content ---------------------------------------------------------------------------------------


def _cve_line(v: dict[str, Any]) -> str:
    flags = [f for f, on in (("KEV", v["is_kev"]), ("exploited", v["exploited"] and not v["is_kev"])) if on]
    sev = SEVERITY.get(v["severity"], v["severity"])
    score = f" {v['cvss_score']:.1f}" if v.get("cvss_score") is not None else ""
    due = f", CISA due {v['kev_due_date']}" if v.get("kev_due_date") else ""
    products = ", ".join(v["products"][:4])
    return f"{v['cve_id']} ({sev}{score}{', ' + ', '.join(flags) if flags else ''}{due}) — {v['title']} [{products}]"


def _overdue_line(v: dict[str, Any]) -> str:
    sev = SEVERITY.get(v["severity"], v["severity"])
    return f"{v['cve_id']} ({sev}) — due {v['due_date']} — {v['title']}"


def _tenant_line(t: dict[str, Any]) -> str:
    services = ", ".join(t["services"][:2])
    if t["kind"] == "issue":
        return f"Service incident {t['external_id']} ({services}): {t['title']}" + (
            f" — {t['status']}" if t.get("status") else ""
        )
    flags = [x for x in ("major change" if t.get("is_major_change") else None, t.get("severity")) if x]
    flags = [f for f in flags if f != "normal"]
    action = f" — action required by {t['action_required_by']}" if t.get("action_required_by") else ""
    return f"{t['external_id']} ({services}): {t['title']}{' [' + ', '.join(flags) + ']' if flags else ''}{action}"


def _incident_line(i: dict[str, Any]) -> str:
    kind = {"breach": "data breach", "ransomware": "ransomware claim (unverified)", "attack": "cyberattack"}[i["kind"]]
    extra = ", ".join(x for x in (i.get("country"), i.get("threat_actor")) if x)
    return f"{i['title']} — {kind}{f' ({extra})' if extra else ''}"


def _portal_link(portal_url: str, path: str) -> str | None:
    base = portal_url.rstrip("/")
    return f"{base}{path}" if base and is_web_url(base) else None


def subject(d: Digest) -> str:
    return f"Microsoft Intelligence Portal: {d.headline()}"


def render_text(d: Digest, portal_url: str, problem: str | None = None) -> str:
    out = [subject(d), ""]
    if problem:
        out += [f"⚠ {problem}", ""]
    if d.vulnerabilities:
        out.append("Vulnerabilities affecting your products")
        for v in d.vulnerabilities:
            out.append(f"- {_cve_line(v)}")
            link = _portal_link(portal_url, f"/security?q={quote(v['cve_id'])}")
            if link:
                out.append(f"  {link}")
        if d.more.get("vulnerabilities"):
            out.append(f"  … and {d.more['vulnerabilities']} more")
        out.append("")
    if d.overdue:
        out.append("Now overdue (remediation due date passed)")
        for v in d.overdue:
            out.append(f"- {_overdue_line(v)}")
        if d.more.get("overdue"):
            out.append(f"  … and {d.more['overdue']} more")
        out.append("")
    if d.tenant:
        out.append("Your Microsoft 365 tenant")
        for t in d.tenant:
            out.append(f"- {_tenant_line(t)}")
        if d.more.get("tenant"):
            out.append(f"  … and {d.more['tenant']} more")
        out.append("")
    if d.news:
        out.append("Important news")
        for a in d.news:
            out.append(f"- [{a['importance']}] {a['title']} ({a['source']})")
            out.append(f"  {a['url']}")
        if d.more.get("news"):
            out.append(f"  … and {d.more['news']} more")
        out.append("")
    if d.incidents:
        out.append("Cyberattacks")
        for i in d.incidents:
            out.append(f"- {_incident_line(i)}")
            out.append(f"  {i['url']}")
        if d.more.get("incidents"):
            out.append(f"  … and {d.more['incidents']} more")
        out.append("")
    link = _portal_link(portal_url, "/")
    if link:
        out.append(f"Open the portal: {link}")
    return "\n".join(out).strip() + "\n"


def render_html(d: Digest, portal_url: str, problem: str | None = None) -> str:
    e = html.escape

    def a(url: str | None, text: str) -> str:
        return f'<a href="{e(url)}">{e(text)}</a>' if url and is_web_url(url) else e(text)

    parts = [f"<h2 style='font-family:sans-serif'>{e(subject(d))}</h2>"]
    if problem:
        parts.append(f"<p style='color:#b91c1c'>⚠ {e(problem)}</p>")

    def section(title: str, items: list[str], more: int) -> None:
        if not items:
            return
        tail = f"<li>… and {more} more</li>" if more else ""
        parts.append(f"<h3 style='font-family:sans-serif'>{e(title)}</h3><ul>{''.join(items)}{tail}</ul>")

    section(
        "Vulnerabilities affecting your products",
        [
            f"<li>{a(_portal_link(portal_url, f'/security?q={quote(v["cve_id"])}'), _cve_line(v))}</li>"
            for v in d.vulnerabilities
        ],
        d.more.get("vulnerabilities", 0),
    )
    section(
        "Now overdue (remediation due date passed)",
        [
            f"<li>{a(_portal_link(portal_url, f'/security?q={quote(v["cve_id"])}'), _overdue_line(v))}</li>"
            for v in d.overdue
        ],
        d.more.get("overdue", 0),
    )
    section(
        "Your Microsoft 365 tenant",
        [f"<li>{a(_portal_link(portal_url, '/tenant'), _tenant_line(t))}</li>" for t in d.tenant],
        d.more.get("tenant", 0),
    )
    section(
        "Important news",
        [f"<li>[{e(x['importance'])}] {a(x['url'], x['title'])} ({e(x['source'])})</li>" for x in d.news],
        d.more.get("news", 0),
    )
    section(
        "Cyberattacks",
        [f"<li>{a(i['url'], _incident_line(i))}</li>" for i in d.incidents],
        d.more.get("incidents", 0),
    )
    link = _portal_link(portal_url, "/")
    if link:
        parts.append(f"<p>{a(link, 'Open the portal')}</p>")
    return "<html><body style='font-family:sans-serif;font-size:14px'>" + "".join(parts) + "</body></html>"


def _md(text: str) -> str:
    # Adaptive Card TextBlocks render a Markdown subset; keep titles from breaking link syntax.
    return text.replace("[", "(").replace("]", ")").replace("*", "").replace("_", " ")


def adaptive_card(d: Digest, portal_url: str, problem: str | None = None) -> dict[str, Any]:
    body: list[dict[str, Any]] = [
        {"type": "TextBlock", "size": "Medium", "weight": "Bolder", "text": "Microsoft Intelligence Portal"},
        {"type": "TextBlock", "text": _md(d.headline()), "wrap": True, "isSubtle": True, "spacing": "None"},
    ]
    if problem:
        body.append({"type": "TextBlock", "text": f"⚠ {_md(problem)}", "wrap": True, "color": "Attention"})

    def section(title: str, lines: list[str], more: int) -> None:
        if not lines:
            return
        body.append({"type": "TextBlock", "text": title, "weight": "Bolder", "spacing": "Medium"})
        if more:
            lines = [*lines, f"… and {more} more"]
        body.append({"type": "TextBlock", "text": "\n".join(f"- {x}" for x in lines), "wrap": True})

    def link(url: str | None, text: str) -> str:
        return f"[{_md(text)}]({url})" if url and is_web_url(url) else _md(text)

    section(
        "Vulnerabilities affecting your products",
        [link(_portal_link(portal_url, f"/security?q={quote(v['cve_id'])}"), _cve_line(v)) for v in d.vulnerabilities],
        d.more.get("vulnerabilities", 0),
    )
    section(
        "Now overdue (remediation due date passed)",
        [link(_portal_link(portal_url, f"/security?q={quote(v['cve_id'])}"), _overdue_line(v)) for v in d.overdue],
        d.more.get("overdue", 0),
    )
    section(
        "Your Microsoft 365 tenant",
        [link(_portal_link(portal_url, "/tenant"), _tenant_line(t)) for t in d.tenant],
        d.more.get("tenant", 0),
    )
    section(
        "Important news",
        [f"{link(x['url'], x['title'])} · {_md(x['source'])}" for x in d.news],
        d.more.get("news", 0),
    )
    section("Cyberattacks", [link(i["url"], _incident_line(i)) for i in d.incidents], d.more.get("incidents", 0))
    card: dict[str, Any] = {
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "type": "AdaptiveCard",
        "version": "1.4",
        "msteams": {"width": "Full"},
        "body": body,
    }
    portal = _portal_link(portal_url, "/")
    if portal:
        card["actions"] = [{"type": "Action.OpenUrl", "title": "Open portal", "url": portal}]
    return {
        "type": "message",
        "attachments": [
            {"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None, "content": card}
        ],
    }


# --- delivery --------------------------------------------------------------------------------------


def send_teams(settings: Settings, payload: dict[str, Any], transport: httpx.BaseTransport | None = None) -> None:
    if settings.teams_webhook_url is None:
        raise DeliveryError("TEAMS_WEBHOOK_URL is not set")
    url = settings.teams_webhook_url.get_secret_value()
    if urlsplit(url).scheme != "https":
        raise DeliveryError("TEAMS_WEBHOOK_URL must be an https:// URL")
    try:
        with httpx.Client(timeout=20.0, transport=transport, headers={"User-Agent": USER_AGENT}) as client:
            r = client.post(url, json=payload)
    except httpx.HTTPError as e:
        raise DeliveryError(f"Teams webhook not reachable: {type(e).__name__}") from e
    if r.status_code >= 300:
        # Never echo the webhook URL (it contains the signature) — only status and a short body.
        raise DeliveryError(f"Teams webhook answered HTTP {r.status_code}: {r.text[:200]}")


def send_email(settings: Settings, to: list[str], subj: str, text: str, html_body: str) -> None:
    if not (settings.smtp_host and settings.smtp_from):
        raise DeliveryError("SMTP_HOST and SMTP_FROM are not set")
    if not to:
        raise DeliveryError("no email recipients configured")
    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = subj, settings.smtp_from, ", ".join(to)
    msg.set_content(text)
    msg.add_alternative(html_body, subtype="html")
    context = ssl.create_default_context()
    try:
        if settings.smtp_security == "ssl":
            server: smtplib.SMTP = smtplib.SMTP_SSL(settings.smtp_host, settings.smtp_port, timeout=20, context=context)
        else:
            server = smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=20)
        with server:
            if settings.smtp_security == "starttls":
                server.starttls(context=context)
            if settings.smtp_username:
                password = settings.smtp_password.get_secret_value() if settings.smtp_password else ""
                server.login(settings.smtp_username, password)
            server.send_message(msg)
    except (OSError, smtplib.SMTPException) as e:
        raise DeliveryError(f"email failed: {type(e).__name__}: {str(e)[:200]}") from e

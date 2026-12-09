"""The weekly management summary as email (text + HTML) and Teams Adaptive Card."""

from __future__ import annotations

import html
from typing import Any
from urllib.parse import quote

from app.news.text import is_web_url
from app.notify.channels import SEVERITY, _md, _portal_link

KIND = {"breach": "data breach", "ransomware": "ransomware claim", "attack": "attack report"}


def subject(r: dict[str, Any]) -> str:
    return f"Weekly security summary {r['from']} – {r['to']}"


def _cve(v: dict[str, Any]) -> str:
    flags = [f for f, on in (("KEV", v["is_kev"]), ("exploited", v["exploited"] and not v["is_kev"])) if on]
    sev = SEVERITY.get(v["severity"], v["severity"])
    extra = f" · due {v['due_date']}" if v.get("due_date") else ""
    prods = f" — {', '.join(v['products'][:3])}" if v.get("products") else ""
    return f"{v['cve_id']} ({sev}{', ' + ', '.join(flags) if flags else ''}){prods}{extra}"


def _sections(r: dict[str, Any]) -> list[tuple[str, list[tuple[str, str | None]], str | None]]:
    """(title, [(line, url)], portal path) — shared by all three renderings."""
    out: list[tuple[str, list[tuple[str, str | None]], str | None]] = []
    top = r["vulnerabilities"]["top_open"][:5]
    if top:
        out.append(
            (
                "Highest-risk open vulnerabilities",
                [(_cve(v), f"/security?q={quote(v['cve_id'])}") for v in top],
                "/security",
            )
        )
    t = r.get("tenant")
    if t and t["action_required"]:
        out.append(
            (
                "Microsoft 365: action required",
                [
                    (
                        f"{x['external_id']} {x['title']} — by {str(x['action_required_by'])[:10]}",
                        "/tenant?kind=message&action=true",
                    )
                    for x in t["action_required"][:5]
                ],
                "/tenant?kind=message&action=true&sort=action",
            )
        )
    dach = r["incidents"]["dach_list"][:5]
    if dach:
        out.append(
            (
                "Cyberattacks in CH / DE / AT",
                [(f"{i['title']} ({i['country']}, {KIND.get(i['kind'], i['kind'])})", i["url"]) for i in dach],
                "/cyberattacks?dach=true",
            )
        )
    news = r["news"][:5]
    if news:
        out.append(("Important Microsoft news", [(f"{n['title']} · {n['source']}", n["url"]) for n in news], "/news"))
    return out


def _abs(portal_url: str, url: str | None) -> str | None:
    if not url:
        return None
    return url if url.startswith("http") else _portal_link(portal_url, url)


def render_text(r: dict[str, Any], portal_url: str) -> str:
    lines = [subject(r), "", *[f"• {h}" for h in r["highlights"]]]
    for title, items, _ in _sections(r):
        lines += ["", title]
        lines += [f"- {text}" for text, _url in items]
    link = _portal_link(portal_url, f"/report?end={r['to']}")
    if link:
        lines += ["", f"Full report: {link}"]
    return "\n".join(lines) + "\n"


def render_html(r: dict[str, Any], portal_url: str) -> str:
    e = html.escape

    def a(url: str | None, text: str) -> str:
        url = _abs(portal_url, url)
        return f'<a href="{e(url)}">{e(text)}</a>' if url and is_web_url(url) else e(text)

    parts = [
        f"<h2>{e(subject(r))}</h2>",
        "<ul>" + "".join(f"<li>{e(h)}</li>" for h in r["highlights"]) + "</ul>",
    ]
    for title, items, _ in _sections(r):
        parts.append(f"<h3>{e(title)}</h3><ul>{''.join(f'<li>{a(u, t)}</li>' for t, u in items)}</ul>")
    link = _portal_link(portal_url, f"/report?end={r['to']}")
    if link:
        parts.append(f"<p>{a(link, 'Open the full report (printable)')}</p>")
    return "<html><body style='font-family:sans-serif;font-size:14px'>" + "".join(parts) + "</body></html>"


def adaptive_card(r: dict[str, Any], portal_url: str) -> dict[str, Any]:
    body: list[dict[str, Any]] = [
        {"type": "TextBlock", "size": "Medium", "weight": "Bolder", "text": _md(subject(r))},
        {"type": "TextBlock", "text": "\n".join(f"- {_md(h)}" for h in r["highlights"]), "wrap": True},
    ]
    for title, items, _ in _sections(r):
        body.append({"type": "TextBlock", "text": title, "weight": "Bolder", "spacing": "Medium"})
        lines = []
        for text, url in items:
            full = _abs(portal_url, url)
            lines.append(f"- [{_md(text)}]({full})" if full and is_web_url(full) else f"- {_md(text)}")
        body.append({"type": "TextBlock", "text": "\n".join(lines), "wrap": True})
    card: dict[str, Any] = {
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "type": "AdaptiveCard",
        "version": "1.4",
        "msteams": {"width": "Full"},
        "body": body,
    }
    link = _portal_link(portal_url, f"/report?end={r['to']}")
    if link:
        card["actions"] = [{"type": "Action.OpenUrl", "title": "Full report", "url": link}]
    return {
        "type": "message",
        "attachments": [
            {"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None, "content": card}
        ],
    }

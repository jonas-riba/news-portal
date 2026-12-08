"""Rule-based product categorisation, relevance scoring and importance.

Deliberately transparent and deterministic (no ML): every category decision can be traced back to a
rule. Confidence reflects the strongest evidence:
    1.0  source default category (e.g. everything from the Intune blog is Intune)
    0.9  structured tag from the source (e.g. M365 Roadmap product tag)
    0.7  title match
    0.4  body-only match
Articles with no category get `uncategorised` — they are kept, never discarded.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

CATEGORIES: dict[str, str] = {
    "intune": "Intune",
    "teams": "Teams",
    "teams-phone": "Teams Phone",
    "sharepoint": "SharePoint",
    "onedrive": "OneDrive",
    "m365-apps": "Microsoft 365 Apps / Office",
    "windows": "Windows 10/11",
    "windows-server": "Windows Server",
    "exchange": "Exchange / Outlook",
    "entra": "Entra ID",
    "defender": "Defender / Security",
    "edge": "Edge",
    "copilot": "Copilot / AI",
    "m365-general": "Microsoft 365 general",
    "uncategorised": "Uncategorised",
}

# Categories the administrator primarily manages (boost relevance).
MONITORED = {"intune", "teams", "teams-phone", "sharepoint", "onedrive", "m365-apps", "windows", "windows-server"}


def _rx(*patterns: str) -> re.Pattern[str]:
    return re.compile(r"\b(?:" + "|".join(patterns) + r")\b", re.I)


RULES: dict[str, re.Pattern[str]] = {
    "intune": _rx(
        r"intune",
        r"endpoint manager",
        r"autopilot",
        r"company portal",
        r"autopatch",
        r"remote help",
        r"endpoint privilege management",
        r"settings catalog",
        r"MDM",
        r"device enrollment",
    ),
    "teams-phone": _rx(
        r"teams phone",
        r"teams calling",
        r"direct routing",
        r"operator connect",
        r"calling plans?",
        r"teams rooms?",
        r"auto attendants?",
        r"call queues?",
        r"PSTN",
        r"emergency calling",
        r"teams devices?",
    ),
    "teams": _rx(r"microsoft teams", r"teams (?:meetings?|chat|channels?|admin center|premium|app|client)"),
    "sharepoint": _rx(r"sharepoint"),
    "onedrive": _rx(r"onedrive"),
    "m365-apps": _rx(
        r"microsoft 365 apps",
        r"office (?:apps?|ltsc|2019|2021|2024)",
        r"click-to-run",
        r"microsoft (?:word|excel|powerpoint)",
        r"excel",
        r"powerpoint",
        r"office deployment tool",
    ),
    "windows-server": _rx(
        r"windows server", r"active directory domain services", r"hyper-v", r"server 20(?:16|19|22|25)"
    ),
    "windows": _rx(
        r"windows 1[01]",
        r"windows updates?",
        r"(?:on|for) windows(?! server)",
        r"windows release health",
        r"windows autopatch",
        r"windows insider",
        r"bitlocker",
        r"windows hello",
        r"windows client",
        # German (heise.de)
        r"(?:unter|für) windows",
        r"windows-updates?",
    ),
    "exchange": _rx(r"exchange online", r"exchange server", r"outlook", r"exchange"),
    "entra": _rx(
        r"entra",
        r"azure ad",
        r"azure active directory",
        r"conditional access",
        r"single sign-on",
        r"multifactor|multi-factor|MFA",
        r"passkeys?",
    ),
    "defender": _rx(
        r"defender",
        r"microsoft sentinel",
        r"purview",
        r"zero[- ]day",
        r"vulnerabilit(?:y|ies)",
        r"CVE-\d{4}-\d+",
        r"ransomware",
        r"phishing",
        r"threat actors?",
        r"malware",
        r"infostealers?",
        r"exploit(?:ed|s)?",
        # German (heise.de)
        r"sicherheitslücken?",
        r"schwachstellen?",
        r"sicherheitsupdates?",
        r"angreifer",
    ),
    "edge": _rx(r"microsoft edge", r"edge for business", r"edge browser"),
    "copilot": _rx(r"copilot", r"agents? 365", r"AI agents?"),
    "m365-general": _rx(r"microsoft 365", r"message center", r"m365", r"office 365", r"tenant"),
}

# Product name "Teams" (capitalised, not "IT teams" / "security teams").
_TEAMS_PRODUCT = re.compile(r"(?<!IT )(?<!IT-)(?<!security )(?<!SOC )\bTeams\b")

# Microsoft context, case-sensitive on purpose ("Windows" the product, not "windows"; "Windows Autopilot",
# not Tesla's). General tech/security sources only keep items that name a Microsoft product.
_MICROSOFT = re.compile(
    r"\b(?:Microsoft|MSRC|Windows|Intune|Azure|Entra|SharePoint|OneDrive|Outlook|Exchange Online|Exchange Server"
    r"|Office 365|M365|Copilot|Defender for|Purview|Autopatch|BitLocker|Hyper-V|Teams Phone|Patch Tuesday)\b"
)

# M365 Roadmap product tags → categories (exact, structured evidence).
ROADMAP_TAGS: dict[str, str] = {
    "microsoft intune": "intune",
    "microsoft teams": "teams",
    "sharepoint": "sharepoint",
    "sharepoint server": "sharepoint",
    "onedrive": "onedrive",
    "microsoft 365 apps": "m365-apps",
    "excel": "m365-apps",
    "word": "m365-apps",
    "powerpoint": "m365-apps",
    "outlook": "exchange",
    "exchange": "exchange",
    "microsoft entra": "entra",
    "microsoft defender for office 365": "defender",
    "microsoft defender xdr": "defender",
    "microsoft purview": "defender",
    "microsoft edge": "edge",
    "microsoft copilot (microsoft 365)": "copilot",
    "microsoft copilot studio": "copilot",
    "windows": "windows",
    "microsoft 365 admin center": "m365-general",
    "microsoft 365": "m365-general",
}

# Signals that an item asks the administrator to act.
_CRITICAL = _rx(
    r"action required",
    r"breaking change",
    r"end of (?:support|life|servicing)",
    r"retir(?:e|es|ed|ement|ing)",
    r"deprecat(?:e|ed|es|ion|ing)",
    r"exploited",
    r"zero[- ]day",
    r"out[- ]of[- ]band",
    r"emergency update",
    r"will (?:no longer|stop) (?:be )?(?:supported|work)",
)
_ADMIN = _rx(
    r"admins?",
    r"administrators?",
    r"policy|policies",
    r"configur(?:e|ation)",
    r"rolling out",
    r"rollout",
    r"general availability",
    r"generally available",
    r"public preview",
    r"powershell",
    r"admin center",
    r"security update",
    r"patch(?:es)?",
    r"compliance",
    r"licen[cs](?:e|ing)",
    r"tenant",
    r"settings?",
    r"known issues?",
    r"message center",
    r"service release",
)
_MARKETING = _rx(
    r"customer stor(?:y|ies)",
    r"webinar",
    r"podcast",
    r"recap",
    r"join us",
    r"register now",
    r"event",
    r"behind the scenes",
    r"the designs we didn't ship",
    r"partner spotlight",
    r"award",
)
_ROADMAP_STATUS = {"launched": 5, "rolling out": 15, "in development": 5, "preview": 5, "cancelled": -25}


@dataclass
class Classification:
    categories: list[str]
    confidence: float
    relevance: int
    importance: str
    reasons: list[str] = field(default_factory=list)


def classify(title: str, text: str, tags: list[str], default_categories: list[str]) -> Classification:
    found: dict[str, float] = {c: 1.0 for c in default_categories if c in CATEGORIES}
    reasons: list[str] = [f"source:{c}" for c in found]

    for tag in tags:
        cat = ROADMAP_TAGS.get(tag.strip().lower())
        if cat:
            found[cat] = max(found.get(cat, 0.0), 0.9)
            reasons.append(f"tag:{tag}")

    body = text[:6000]
    for cat, rx in RULES.items():
        if rx.search(title):
            found[cat] = max(found.get(cat, 0.0), 0.7)
            reasons.append(f"title:{cat}")
        elif rx.search(body):
            found[cat] = max(found.get(cat, 0.0), 0.4)
            reasons.append(f"body:{cat}")

    if "teams" not in found or found["teams"] < 0.7:
        if _TEAMS_PRODUCT.search(title):
            found["teams"] = 0.7
            reasons.append("title:teams")
        elif _TEAMS_PRODUCT.search(body):
            found.setdefault("teams", 0.4)
    # "Teams Phone" implies Teams; a bare "teams" match in the body is weak evidence on its own.
    if "teams-phone" in found:
        found.setdefault("teams", found["teams-phone"])
    if "windows-server" in found and found.get("windows", 0) <= 0.4 and not RULES["windows"].search(title):
        found.pop("windows", None)

    categories = sorted(found, key=lambda c: (-found[c], c))
    confidence = max(found.values(), default=0.0)
    if not categories:
        categories, confidence = ["uncategorised"], 0.0

    # --- relevance (0..100) for an M365 / endpoint administrator
    score = 25
    strong = [c for c in categories if c in MONITORED and found.get(c, 0) >= 0.7]
    weak = [c for c in categories if c in MONITORED and 0 < found.get(c, 0) < 0.7]
    score += 25 if strong else (10 if weak else 0)
    if any(c in ("entra", "exchange", "defender", "edge", "m365-general") for c in categories):
        score += 5
    combined = f"{title} {body[:2500]}"
    critical_hit = _CRITICAL.search(combined)
    if critical_hit:
        score += 20
        reasons.append(f"critical:{critical_hit.group(0).lower()}")
    admin_hits = {m.group(0).lower() for m in _ADMIN.finditer(combined)}
    score += min(12, 3 * len(admin_hits))
    if _MARKETING.search(title):
        score -= 20
        reasons.append("marketing")
    lowered_tags = {t.strip().lower() for t in tags}
    for tag in lowered_tags:
        score += _ROADMAP_STATUS.get(tag, 0)
    score = max(0, min(100, score))

    # critical = the title itself announces an action/retirement/exploit for a product the admin runs;
    # high = the same signal in the body, or a very high score (e.g. a monitored feature rolling out).
    cancelled = "cancelled" in lowered_tags
    if critical_hit and strong and not cancelled and _CRITICAL.search(title):
        importance = "critical"
    elif (critical_hit and (strong or weak) and not cancelled) or score >= 75:
        importance = "high"
    elif score >= 40:
        importance = "normal"
    else:
        importance = "low"
    return Classification(categories, round(confidence, 2), score, importance, reasons)


def in_scope(title: str, text: str, cls: Classification) -> bool:
    """Filter for general tech/security sources (fetch_config.only_matching, e.g. heise, Wired).

    Keep an item only if it falls into one of the portal's categories AND is about Microsoft: a
    Microsoft product named in the title, or named in the text while a category matched the title.
    Generic words ("ransomware", "AI agents", "MFA", "exchange") alone are not enough.
    """
    if cls.categories == ["uncategorised"]:
        return False
    if _MICROSOFT.search(title) or _TEAMS_PRODUCT.search(title):
        return True
    return cls.confidence >= 0.7 and bool(_MICROSOFT.search(text[:3000]))

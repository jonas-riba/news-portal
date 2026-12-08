"""URL canonicalisation, title normalisation, HTML → text and extractive summaries."""

from __future__ import annotations

import hashlib
import re
import unicodedata
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from bs4 import BeautifulSoup

# Query parameters that only track the visitor; everything else may identify content (e.g. roadmap ?id=).
_TRACKING = re.compile(r"^(utm_.*|ocid|wt\.mc_id|mc_id|fbclid|gclid|cmpid|icid|clcid|rss|source|ref)$", re.I)
# Hosts whose path is case-insensitive in practice (avoid duplicates differing only in case).
_CASE_INSENSITIVE_PATH_HOSTS = {"learn.microsoft.com", "techcommunity.microsoft.com", "www.microsoft.com"}


def is_web_url(url: object) -> bool:
    """True for absolute http(s) URLs only. Links from feeds and APIs are third-party data:
    javascript:, data:, file: and relative URLs are never stored or rendered as links."""
    if not isinstance(url, str) or len(url) > 4000:
        return False
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return False
    return parts.scheme in ("http", "https") and bool(parts.hostname)


def canonical_url(url: str, keep_fragment: bool = False) -> str:
    parts = urlsplit(url.strip())
    scheme = "https" if parts.scheme in ("http", "https") else parts.scheme
    host = parts.netloc.lower().removesuffix(":443").removesuffix(":80")
    path = parts.path or "/"
    if host in _CASE_INSENSITIVE_PATH_HOSTS:
        path = path.lower()
    if len(path) > 1:
        path = path.rstrip("/")
    query = urlencode(
        sorted((k, v) for k, v in parse_qsl(parts.query, keep_blank_values=False) if not _TRACKING.match(k))
    )
    fragment = parts.fragment if keep_fragment else ""
    return urlunsplit((scheme, host, path, query, fragment))


def normalize_title(title: str) -> str:
    """Case/punctuation-insensitive form used for cross-source duplicate detection."""
    t = unicodedata.normalize("NFKC", title).lower()
    t = t.replace("’", "'").replace("‘", "'").replace("“", '"').replace("”", '"')
    t = re.sub(r"[^\w\s]", " ", t)
    return re.sub(r"\s+", " ", t).strip()


_BOILERPLATE = [
    re.compile(r"The post .{0,300}? appeared first on .{0,200}?\.", re.S),
    re.compile(r"\bRead more\b\.?$", re.I),
]


def html_to_text(html: str) -> str:
    if not html:
        return ""
    soup = BeautifulSoup(html, "html.parser")
    for tag in soup(["script", "style", "img", "figure", "iframe", "noscript"]):
        tag.decompose()
    text = soup.get_text(" ", strip=True)
    for pat in _BOILERPLATE:
        text = pat.sub("", text)
    text = text.replace("\xa0", " ")
    return re.sub(r"\s+", " ", text).strip()


_SENTENCE_END = re.compile(r"(?<=[.!?])\s+(?=[A-Z0-9\"'(])")


def summarize(text: str, max_chars: int = 420) -> str:
    """Extractive summary: the leading sentences that fit, never cut mid-word."""
    text = text.strip()
    if len(text) <= max_chars:
        return text
    out = ""
    for sentence in _SENTENCE_END.split(text):
        candidate = f"{out} {sentence}".strip()
        if len(candidate) > max_chars:
            break
        out = candidate
    if len(out) >= 80:
        return out
    cut = text[:max_chars].rsplit(" ", 1)[0]
    return cut.rstrip(",;:-") + " …"


def content_hash(*parts: str) -> str:
    h = hashlib.sha256()
    for p in parts:
        h.update(p.encode("utf-8", "replace"))
        h.update(b"\x00")
    return h.hexdigest()

"""Text processing, categorisation and parsers (against trimmed real responses from 2026-12-07)."""

from pathlib import Path

import pytest

from app.collectors.learn_whatsnew import parse_whatsnew
from app.collectors.rss import parse_feed
from app.news.categorize import classify
from app.news.text import canonical_url, html_to_text, normalize_title, summarize

FIX = Path(__file__).parent / "fixtures"


@pytest.mark.parametrize(
    "url,expected",
    [
        (
            "http://WWW.Microsoft.com/en-US/Security/Blog/Post/?utm_source=rss&utm_medium=x",
            "https://www.microsoft.com/en-us/security/blog/post",
        ),
        (
            "https://www.microsoft.com/microsoft-365/roadmap?id=566997&ocid=abc",
            "https://www.microsoft.com/microsoft-365/roadmap?id=566997",
        ),
        (
            "https://techcommunity.microsoft.com/t5/x/ba-p/123#comments",
            "https://techcommunity.microsoft.com/t5/x/ba-p/123",
        ),
        ("https://example.com/A/B/", "https://example.com/A/B"),
    ],
)
def test_canonical_url(url, expected):
    assert canonical_url(url) == expected


def test_canonical_url_keeps_anchor_for_learn_items():
    u = "https://learn.microsoft.com/en-us/intune/whats-new#maintenance-windows"
    assert canonical_url(u, keep_fragment=True).endswith("#maintenance-windows")


def test_normalize_title():
    assert normalize_title("What’s New in Microsoft Intune – February!") == normalize_title(
        "what's new in microsoft intune february"
    )


def test_html_to_text_removes_wordpress_boilerplate():
    html = (
        '<p>Real text here.</p><p>The post <a href="x">Title</a> appeared first on <a>Microsoft Security Blog</a>.</p>'
    )
    assert html_to_text(html) == "Real text here."


def test_summarize_keeps_whole_sentences():
    text = "First sentence is here. " * 30
    s = summarize(text, 120)
    assert len(s) <= 120 and s.endswith(".")
    assert summarize("short") == "short"


def test_categorise_source_default_and_title():
    c = classify("New maintenance windows for Windows updates", "Configure in Intune", [], ["intune"])
    assert c.categories[0] == "intune" and c.confidence == 1.0
    assert "windows" in c.categories


def test_it_teams_is_not_microsoft_teams():
    c = classify("How security teams respond to phishing", "IT teams and SOC teams triage alerts.", [], [])
    assert "teams" not in c.categories


def test_roadmap_tags_map_to_categories():
    c = classify(
        "Default meeting templates", "Admins can set templates.", ["Rolling out", "Microsoft Teams", "Web"], []
    )
    assert c.categories[0] == "teams" and c.confidence == 0.9


def test_retirement_in_title_is_critical():
    c = classify(
        "Setup Assistant legacy deprecation for Apple enrollment profiles", "Action required by admins.", [], ["intune"]
    )
    assert c.importance == "critical"


def test_uncategorised_items_are_kept_with_low_relevance():
    c = classify("Dynamics 365 Commerce: store layout designer", "Retail feature.", ["Dynamics 365 Commerce"], [])
    assert c.categories == ["uncategorised"] and c.importance == "low"


def test_cancelled_roadmap_items_are_never_critical():
    c = classify("Microsoft Teams: retire classic client", "Deprecation", ["Cancelled", "Microsoft Teams"], [])
    assert c.importance != "critical"


def test_parse_real_roadmap_feed():
    items = parse_feed((FIX / "m365_roadmap_sample.xml").read_bytes())
    assert len(items) == 6
    first = items[0]
    assert first.external_id.isdigit() and first.url.startswith("https://www.microsoft.com/microsoft-365/roadmap?id=")
    assert first.published_at is not None and first.tags


def test_parse_real_security_blog_feed():
    items = parse_feed((FIX / "security_blog_sample.xml").read_bytes())
    assert len(items) == 4 and all(i.title and i.published_at for i in items)
    assert "appeared first on" not in html_to_text(items[0].content_html)


def test_parse_real_intune_whats_new_page():
    url = "https://learn.microsoft.com/en-us/intune/whats-new"
    items = parse_whatsnew((FIX / "intune_whats_new_sample.html").read_text(encoding="utf-8"), url)
    assert len(items) >= 10
    first = items[0]
    assert first.url.startswith(url + "#") and first.published_at is not None
    assert first.tags and first.tags[-1].startswith("Week of")
    assert len(html_to_text(first.content_html)) > 50
    assert len({i.external_id for i in items}) == len(items)  # anchors are unique


def test_invalid_feed_is_an_error():
    from app.collectors.http import FetchError

    with pytest.raises(FetchError):
        parse_feed(b"<html>not a feed</html>")

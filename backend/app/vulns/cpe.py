"""CPE 2.3 helpers: cpe:2.3:<part>:<vendor>:<product>:<version>:<update>:…"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Cpe:
    part: str
    vendor: str
    product: str
    version: str


def parse_cpe(cpe: str) -> Cpe | None:
    # Escaped colons ("\:") are rare in vendor/product; replace them before splitting.
    parts = cpe.replace("\\:", "\x00").split(":")
    if len(parts) < 5 or parts[0] != "cpe" or parts[1] != "2.3":
        return None
    version = parts[5] if len(parts) > 5 else "*"
    return Cpe(parts[2], parts[3].replace("\x00", ":"), parts[4].replace("\x00", ":"), version)


def _component_matches(pattern: str, value: str) -> bool:
    pattern, value = pattern.lower(), value.lower()
    if pattern in ("*", ""):
        return True
    if pattern.endswith("*"):
        return value.startswith(pattern[:-1])
    return pattern == value


def matches_pattern(criteria: str, pattern: str) -> bool:
    """Does an NVD match criteria fall under an inventory pattern (part, vendor, product)?"""
    c, p = parse_cpe(criteria), parse_cpe(pattern + (":*" if pattern.count(":") == 4 else ""))
    if c is None or p is None:
        return False
    return (
        _component_matches(p.part, c.part)
        and _component_matches(p.vendor, c.vendor)
        and _component_matches(p.product, c.product)
    )


def validate_pattern(pattern: str) -> bool:
    p = parse_cpe(pattern + (":*" if pattern.count(":") == 4 else ""))
    return p is not None and p.part in ("a", "o", "h", "*") and bool(p.vendor) and bool(p.product)

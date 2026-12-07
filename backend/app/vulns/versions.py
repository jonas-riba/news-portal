"""Version comparison for affected-range checks.

Versions are compared component-wise as integers ("10.0.26100.4652" < "10.0.26100.4946",
"131.0.6778.86" < "131.0.6778.108"). Non-numeric suffixes are ignored; anything that cannot be
parsed returns None so callers can fall back to "potential" instead of guessing.
"""

from __future__ import annotations

import re

_NUM = re.compile(r"\d+")


def parse_version(v: str | None) -> tuple[int, ...] | None:
    if not v or v in ("*", "-"):
        return None
    parts = _NUM.findall(v)
    return tuple(int(p) for p in parts) if parts else None


def compare(a: tuple[int, ...], b: tuple[int, ...]) -> int:
    n = max(len(a), len(b))
    pa, pb = a + (0,) * (n - len(a)), b + (0,) * (n - len(b))
    return (pa > pb) - (pa < pb)


def in_range(
    version: str,
    *,
    exact: str | None = None,
    start_incl: str | None = None,
    start_excl: str | None = None,
    end_incl: str | None = None,
    end_excl: str | None = None,
) -> bool | None:
    """True/False if the range can be evaluated, None if it cannot (no usable bounds)."""
    v = parse_version(version)
    if v is None:
        return None
    ex = parse_version(exact)
    if ex is not None:
        return compare(v, ex) == 0
    bounds = [parse_version(x) for x in (start_incl, start_excl, end_incl, end_excl)]
    if all(b is None for b in bounds):
        return None
    si, se, ei, ee = bounds
    if si is not None and compare(v, si) < 0:
        return False
    if se is not None and compare(v, se) <= 0:
        return False
    if ei is not None and compare(v, ei) > 0:
        return False
    if ee is not None and compare(v, ee) >= 0:
        return False
    return True


def same_line(version: str, fixed_build: str) -> bool:
    """A fix applies to a deployed version only within the same release line (all but the last part).

    "10.0.26100.4652" vs fixed "10.0.26100.4946" → same line; vs "10.0.22631.5624" → different OS release.
    """
    v, f = parse_version(version), parse_version(fixed_build)
    if v is None or f is None or len(f) < 2:
        return False
    return v[: len(f) - 1] == f[:-1]

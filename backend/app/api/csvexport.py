"""CSV downloads that open cleanly in Excel (UTF-8 with BOM, semicolon) and cannot inject formulas."""

from __future__ import annotations

import csv
import io
from collections.abc import Iterable, Sequence

from fastapi import Response

from app.models.base import utcnow

EXPORT_LIMIT = 5000


def cell(value: object) -> str:
    """Text for one cell; text starting like a formula is prefixed with ' (CSV injection)."""
    if value is None:
        return ""
    text = str(value).replace("\r", " ").replace("\n", " ")
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t") else text


def csv_response(name: str, header: Sequence[str], rows: Iterable[Sequence[object]]) -> Response:
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";")
    w.writerow(header)
    for row in rows:
        w.writerow([cell(v) for v in row])
    stamp = utcnow().strftime("%Y%m%d-%H%M")
    return Response(
        "﻿" + buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{name}-{stamp}.csv"'},
    )

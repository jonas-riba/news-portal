from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.models import CollectorState


def get_state(db: Session, key: str) -> Any:
    row = db.get(CollectorState, key)
    return row.value if row else None


def set_state(db: Session, key: str, value: Any) -> None:
    row = db.get(CollectorState, key)
    if row is None:
        db.add(CollectorState(key=key, value=value))
    else:
        row.value = value

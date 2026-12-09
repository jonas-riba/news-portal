"""/api/retention — optional pruning of old news and cyberattack entries (see app/services/maintenance.py)."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel, Field

from app.api.deps import CurrentUser, DbDep
from app.services.maintenance import load_retention, save_retention

router = APIRouter(prefix="/api/retention", tags=["retention"])


class Retention(BaseModel):
    enabled: bool
    articles_days: int = Field(ge=30, le=3650)
    incidents_days: int = Field(ge=30, le=3650)


@router.get("", response_model=Retention)
def get_retention(_: CurrentUser, db: DbDep) -> Retention:
    return Retention(**load_retention(db))


@router.put("", response_model=Retention)
def put_retention(body: Retention, user: CurrentUser, db: DbDep) -> Retention:
    try:
        policy = save_retention(db, body.model_dump(), user.id)
    except ValueError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(e)) from None
    db.commit()
    return Retention(**policy)

"""/api/sla — remediation due-date policy (see app/vulns/sla.py)."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel, Field

from app.api.deps import CurrentUser, DbDep
from app.vulns.sla import load_policy, save_policy

router = APIRouter(prefix="/api/sla", tags=["sla"])


class Policy(BaseModel):
    enabled: bool
    exploited: int = Field(ge=1, le=730)
    critical: int = Field(ge=1, le=730)
    high: int = Field(ge=1, le=730)
    medium: int = Field(ge=1, le=730)
    low: int = Field(ge=1, le=730)
    use_kev_due_date: bool


@router.get("", response_model=Policy)
def get_policy(_: CurrentUser, db: DbDep) -> Policy:
    return Policy(**load_policy(db))


@router.put("", response_model=Policy)
def put_policy(body: Policy, user: CurrentUser, db: DbDep) -> Policy:
    try:
        policy = save_policy(db, body.model_dump(), user.id)
    except ValueError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(e)) from None
    db.commit()
    return Policy(**policy)

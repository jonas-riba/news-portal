"""/api/products — the monitored product inventory (changes re-match immediately)."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from fastapi import APIRouter, HTTPException, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.api.deps import CurrentUser, DbDep
from app.api.routes.vulnerabilities import product_counts
from app.models import Product
from app.vulns.matching import rematch
from app.vulns.products import clean_list, validate_product
from app.vulns.version_hints import version_hints

router = APIRouter(prefix="/api/products", tags=["products"])


class ProductIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    vendor: str = Field(default="", max_length=200)
    aliases: list[str] = []
    cpe_patterns: list[str] = []
    msrc_product_patterns: list[str] = []
    deployed_versions: list[str] = []
    is_cloud_service: bool = False
    enabled: bool = True
    notes: str = Field(default="", max_length=2000)
    version_source: Literal["manual", "intune"] = "manual"
    intune_patterns: list[str] = []
    # "Kept current": updates installed within N days (None = off), see app/vulns/matching.py.
    update_window_days: int | None = Field(default=None, ge=1, le=365)


class ProductPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    vendor: str | None = Field(default=None, max_length=200)
    aliases: list[str] | None = None
    cpe_patterns: list[str] | None = None
    msrc_product_patterns: list[str] | None = None
    deployed_versions: list[str] | None = None
    is_cloud_service: bool | None = None
    enabled: bool | None = None
    notes: str | None = Field(default=None, max_length=2000)
    version_source: Literal["manual", "intune"] | None = None
    intune_patterns: list[str] | None = None
    update_window_days: int | None = Field(default=None, ge=1, le=365)


class ProductOut(ProductIn):
    id: int
    seeded: bool
    updated_at: datetime
    match_counts: dict[str, int]
    version_devices: dict[str, int] = {}
    versions_synced_at: datetime | None = None


def _clean(data: dict) -> dict:
    for k, n in (
        ("aliases", 200),
        ("cpe_patterns", 300),
        ("msrc_product_patterns", 300),
        ("deployed_versions", 64),
        ("intune_patterns", 200),
    ):
        if k in data and data[k] is not None:
            data[k] = clean_list(data[k], n)
    if data.get("name"):
        data["name"] = data["name"].strip()
    return data


def _out(p: Product, counts: dict[int, dict[str, int]]) -> ProductOut:
    return ProductOut(
        id=p.id,
        name=p.name,
        vendor=p.vendor,
        aliases=list(p.aliases or []),
        cpe_patterns=list(p.cpe_patterns or []),
        msrc_product_patterns=list(p.msrc_product_patterns or []),
        deployed_versions=list(p.deployed_versions or []),
        is_cloud_service=p.is_cloud_service,
        enabled=p.enabled,
        notes=p.notes or "",
        version_source=p.version_source,
        intune_patterns=list(p.intune_patterns or []),
        update_window_days=p.update_window_days,
        version_devices=dict(p.version_devices or {}),
        versions_synced_at=p.versions_synced_at,
        seeded=p.seeded,
        updated_at=p.updated_at,
        match_counts=counts.get(p.id, {}),
    )


@router.get("", response_model=list[ProductOut])
def list_products(_: CurrentUser, db: DbDep) -> list[ProductOut]:
    counts = product_counts(db)
    return [_out(p, counts) for p in db.scalars(select(Product).order_by(Product.name)).all()]


def _save_and_rematch(db: DbDep, p: Product) -> ProductOut:
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "A product with this name already exists") from None
    if p.enabled:
        rematch(db, product_ids=[p.id])
    else:
        rematch(db)  # removes matches of the disabled product
    db.commit()
    return _out(p, product_counts(db))


@router.post("", response_model=ProductOut, status_code=status.HTTP_201_CREATED)
def create_product(body: ProductIn, _: CurrentUser, db: DbDep) -> ProductOut:
    data = _clean(body.model_dump())
    try:
        validate_product(data)
    except ValueError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(e)) from None
    p = Product(**data)
    db.add(p)
    return _save_and_rematch(db, p)


@router.patch("/{product_id}", response_model=ProductOut)
def update_product(product_id: int, body: ProductPatch, _: CurrentUser, db: DbDep) -> ProductOut:
    p = db.get(Product, product_id)
    if p is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Product not found")
    data = _clean(body.model_dump(exclude_unset=True))
    keys = ("name", "cpe_patterns", "deployed_versions", "version_source", "intune_patterns")
    merged = {**{k: getattr(p, k) for k in keys}, **data}
    try:
        validate_product(merged)
    except ValueError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(e)) from None
    for k, v in data.items():
        setattr(p, k, v)
    return _save_and_rematch(db, p)


@router.get("/{product_id}/version-hints")
def get_version_hints(product_id: int, _: CurrentUser, db: DbDep) -> dict:
    p = db.get(Product, product_id)
    if p is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Product not found")
    return version_hints(db, p)


@router.delete("/{product_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_product(product_id: int, _: CurrentUser, db: DbDep) -> Response:
    p = db.get(Product, product_id)
    if p is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Product not found")
    db.delete(p)  # matches cascade
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)

"""
Reconnaissance, canonical attack surface, prioritization, and scope promotion API.

GET  /assessments/{id}/assets
GET  /assessments/{id}/assets/{asset_id}
POST /assessments/{id}/assets/promote-bulk
POST /assessments/{id}/assets/{asset_id}/promote
POST /assessments/{id}/assets/{asset_id}/reject
GET  /assessments/{id}/endpoints
POST /assessments/{id}/endpoints/reprioritize
GET  /assessments/{id}/technologies
GET  /assessments/{id}/attack-surface
GET  /assessments/{id}/recon-summary
GET  /assessments/{id}/coverage
"""

from __future__ import annotations

import ipaddress
import logging
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import asc, desc, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.api.schemas.attack_surface_schemas import (
    AssetDetailResponse,
    AssetResponse,
    AttackSurfaceResponse,
    BulkPromoteRequest,
    BulkPromotionResponse,
    EndpointResponse,
    LinkedTechnologyChip,
    PriorityReasonItem,
    PromoteAssetRequest,
    PromotionResponse,
    ReconSummaryResponse,
    RejectAssetRequest,
    ReprioritizeResponse,
    SurfaceEdge,
    SurfaceNode,
    TechnologyResponse,
)
from backend.core.attack_surface import (
    canonical_asset_identity,
    classify_asset_scope,
    normalize_host,
)
from backend.core.auth import require_auth
from backend.core.event_manager import EventManager
from backend.core.finding_normalizer import _sanitize_text
from backend.core.result_normalizer import reprioritize_assessment_endpoints
from backend.core.scope_manager import ScopeManager
from backend.core.target_validator import TargetValidator
from backend.database.database import get_db
from backend.database.models import (
    Assessment,
    AssessmentStatus,
    Asset,
    AssetScopeStatus,
    CoverageEntry,
    Endpoint,
    EndpointTechnology,
    ScopeEntry,
    ScopeType,
    Technology,
)
from backend.database.repositories import AssessmentRepository

logger = logging.getLogger("Vulnivity.api.reconnaissance")
router = APIRouter(tags=["Reconnaissance"])


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

async def _asset_counts(
    db: AsyncSession,
    assessment_id: str,
    asset_ids: list[str],
) -> tuple[dict[str, int], dict[str, int], dict[str, int]]:
    if not asset_ids:
        return {}, {}, {}
    ep_rows = (
        await db.execute(
            select(Endpoint.asset_id, func.count(Endpoint.id))
            .where(Endpoint.assessment_id == assessment_id, Endpoint.asset_id.in_(asset_ids))
            .group_by(Endpoint.asset_id)
        )
    ).all()
    hp_rows = (
        await db.execute(
            select(Endpoint.asset_id, func.count(Endpoint.id))
            .where(
                Endpoint.assessment_id == assessment_id,
                Endpoint.asset_id.in_(asset_ids),
                Endpoint.priority_tier.in_(["critical", "high"]),
            )
            .group_by(Endpoint.asset_id)
        )
    ).all()
    tech_rows = (
        await db.execute(
            select(Technology.asset_id, func.count(Technology.id))
            .where(Technology.assessment_id == assessment_id, Technology.asset_id.in_(asset_ids))
            .group_by(Technology.asset_id)
        )
    ).all()
    return (
        {str(r[0]): int(r[1]) for r in ep_rows if r[0]},
        {str(r[0]): int(r[1]) for r in tech_rows if r[0]},
        {str(r[0]): int(r[1]) for r in hp_rows if r[0]},
    )


def _serialize_asset(
    asset: Asset,
    ep_counts: dict[str, int],
    tech_counts: dict[str, int],
    hp_counts: dict[str, int],
) -> AssetResponse:
    base = AssetResponse.model_validate(asset)
    base.endpoint_count = ep_counts.get(asset.id, 0)
    base.technology_count = tech_counts.get(asset.id, 0)
    base.high_priority_endpoint_count = hp_counts.get(asset.id, 0)
    return base


async def _serialize_endpoints(
    db: AsyncSession,
    assessment_id: str,
    endpoints: list[Endpoint],
) -> list[EndpointResponse]:
    if not endpoints:
        return []
    asset_ids = list({e.asset_id for e in endpoints if e.asset_id})
    asset_values: dict[str, str] = {}
    if asset_ids:
        a_rows = (
            await db.execute(select(Asset.id, Asset.asset_value).where(Asset.id.in_(asset_ids)))
        ).all()
        asset_values = {str(r[0]): str(r[1]) for r in a_rows}

    ep_ids = [e.id for e in endpoints]
    tech_map: dict[str, list[LinkedTechnologyChip]] = {}
    link_rows = (
        await db.execute(
            select(
                EndpointTechnology.endpoint_id,
                Technology.id,
                Technology.technology_name,
                Technology.version,
                Technology.category,
                EndpointTechnology.detection_source,
            )
            .join(Technology, Technology.id == EndpointTechnology.technology_id)
            .where(
                EndpointTechnology.assessment_id == assessment_id,
                EndpointTechnology.endpoint_id.in_(ep_ids),
            )
        )
    ).all()
    for ep_id, tid, tname, tver, tcat, tsrc in link_rows:
        tech_map.setdefault(str(ep_id), []).append(
            LinkedTechnologyChip(
                id=str(tid),
                technology_name=str(tname),
                version=tver,
                category=tcat,
                detection_source=tsrc,
            )
        )

    out: list[EndpointResponse] = []
    for e in endpoints:
        resp = EndpointResponse.model_validate(e)
        resp.asset_value = asset_values.get(e.asset_id) if e.asset_id else None
        resp.technologies = tech_map.get(e.id, [])
        if e.priority_reasons:
            resp.priority_reasons = [
                PriorityReasonItem(**r) for r in e.priority_reasons if isinstance(r, dict)
            ]
        out.append(resp)
    return out


async def _build_summary(db: AsyncSession, assessment_id: str) -> ReconSummaryResponse:
    type_rows = (
        await db.execute(
            select(Asset.asset_type, func.count(Asset.id))
            .where(Asset.assessment_id == assessment_id)
            .group_by(Asset.asset_type)
        )
    ).all()
    asset_types = {str(r[0]): int(r[1]) for r in type_rows}
    assets_total = sum(asset_types.values())

    scope_rows = (
        await db.execute(
            select(Asset.scope_status, func.count(Asset.id))
            .where(Asset.assessment_id == assessment_id)
            .group_by(Asset.scope_status)
        )
    ).all()
    scope_status_counts = {str(r[0]): int(r[1]) for r in scope_rows}

    scan_rows = (
        await db.execute(
            select(Asset.scan_status, func.count(Asset.id))
            .where(Asset.assessment_id == assessment_id)
            .group_by(Asset.scan_status)
        )
    ).all()
    asset_scan_status_counts = {str(r[0]): int(r[1]) for r in scan_rows}

    ep_count = (
        await db.execute(select(func.count(Endpoint.id)).where(Endpoint.assessment_id == assessment_id))
    ).scalar_one()

    prio_rows = (
        await db.execute(
            select(Endpoint.priority_tier, func.count(Endpoint.id))
            .where(Endpoint.assessment_id == assessment_id)
            .group_by(Endpoint.priority_tier)
        )
    ).all()
    endpoint_priority_counts = {str(r[0]): int(r[1]) for r in prio_rows}

    cat_rows = (
        await db.execute(
            select(Endpoint.endpoint_category, func.count(Endpoint.id))
            .where(Endpoint.assessment_id == assessment_id)
            .group_by(Endpoint.endpoint_category)
        )
    ).all()
    endpoint_category_counts = {str(r[0] or "general"): int(r[1]) for r in cat_rows}

    tech_count = (
        await db.scalar(select(func.count(Technology.id)).where(Technology.assessment_id == assessment_id))
    ) or 0
    tech_rows = (
        await db.execute(
            select(Technology.technology_name)
            .where(Technology.assessment_id == assessment_id)
            .order_by(Technology.detected_at, Technology.id)
            .limit(10)
        )
    ).all()
    top_techs = list(dict.fromkeys(str(r[0]) for r in tech_rows))

    orphaned_eps = (
        await db.execute(
            select(func.count(Endpoint.id)).where(
                Endpoint.assessment_id == assessment_id, Endpoint.asset_id.is_(None)
            )
        )
    ).scalar_one()
    orphaned_techs = (
        await db.execute(
            select(func.count(Technology.id)).where(
                Technology.assessment_id == assessment_id, Technology.asset_id.is_(None)
            )
        )
    ).scalar_one()

    return ReconSummaryResponse(
        assessment_id=assessment_id,
        assets_total=assets_total,
        endpoints_total=int(ep_count),
        technologies_total=int(tech_count),
        asset_types=asset_types,
        top_technologies=top_techs,
        scope_status_counts=scope_status_counts,
        endpoint_priority_counts=endpoint_priority_counts,
        endpoint_category_counts=endpoint_category_counts,
        asset_scan_status_counts=asset_scan_status_counts,
        candidates_pending_review=scope_status_counts.get(AssetScopeStatus.CANDIDATE.value, 0),
        orphaned_endpoints=int(orphaned_eps),
        orphaned_technologies=int(orphaned_techs),
        truncated_by_cap=asset_scan_status_counts.get("skipped_cap", 0),
    )


def _derive_promotion_scope(
    asset: Asset,
    requested_type: str | None,
    requested_value: str | None,
) -> tuple[ScopeType, str]:
    """Derive and strictly validate the ScopeEntry type/value matching the target asset."""
    _, parsed_host, _, _, _ = canonical_asset_identity(asset.asset_type, asset.asset_value)
    asset_host = normalize_host(asset.host or parsed_host or "")
    if not asset_host:
        raise HTTPException(status_code=422, detail="Asset does not have a promotable host or IP value")

    is_ip = False
    try:
        ipaddress.ip_address(asset_host)
        is_ip = True
    except ValueError:
        is_ip = False

    if requested_type is None:
        scope_type_str = "ip_address" if is_ip else "hostname"
    else:
        scope_type_str = requested_type

    if scope_type_str == "url_path":
        if not requested_value or not requested_value.startswith("/"):
            raise HTTPException(status_code=422, detail="Provide an absolute literal path prefix for url_path promotion")
        return ScopeType.URL_PATH, requested_value.strip()

    if scope_type_str == "ip_address":
        if not is_ip:
            raise HTTPException(status_code=422, detail="ip_address scope requires an IP asset")
        value = normalize_host(requested_value or asset_host)
        if value != asset_host:
            raise HTTPException(status_code=422, detail="scope_value must match the selected asset IP")
        return ScopeType.IP_ADDRESS, value

    if scope_type_str == "domain":
        if is_ip:
            raise HTTPException(status_code=422, detail="Cannot promote an IP address as a domain wildcard")
        value = normalize_host(requested_value or asset_host)
        if not (asset_host == value or asset_host.endswith("." + value)):
            raise HTTPException(status_code=422, detail="domain scope_value must match or be a parent domain of the asset")
        return ScopeType.DOMAIN, value

    value = normalize_host(requested_value or asset_host)
    if value != asset_host:
        raise HTTPException(status_code=422, detail="scope_value must match the selected asset hostname")
    return ScopeType.HOSTNAME, value


async def _reclassify_assessment_assets(
    db: AsyncSession,
    assessment: Assessment,
    exclude_asset_ids: set[str] | None = None,
) -> int:
    """Re-evaluate asset scope_status values against current ScopeEntry rules (never creates ScopeEntries)."""
    updated_mgr = ScopeManager.from_assessment(assessment.scope_entries)
    other_assets = (
        await db.execute(select(Asset).where(Asset.assessment_id == assessment.id))
    ).scalars().all()
    reclassified = 0
    excluded = exclude_asset_ids or set()
    for other in other_assets:
        if other.id in excluded:
            continue
        new_status = classify_asset_scope(
            other.asset_type,
            other.asset_value,
            updated_mgr,
            is_primary=other.is_primary,
            existing_status=other.scope_status,
        )
        if new_status != other.scope_status:
            other.scope_status = new_status
            if new_status in (AssetScopeStatus.IN_SCOPE.value, AssetScopeStatus.PROMOTED.value) and other.scan_status == "skipped_scope":
                other.scan_status = "not_scanned"
            reclassified += 1
    return reclassified


async def _promote_single_asset(
    db: AsyncSession,
    assessment: Assessment,
    asset: Asset,
    payload_scope_type: str | None,
    payload_scope_value: str | None,
    notes: str | None,
    operator: str,
    *,
    reclassify_siblings: bool = True,
) -> PromotionResponse:
    mid_scan = assessment.status == AssessmentStatus.RUNNING
    scope_type, scope_value = _derive_promotion_scope(asset, payload_scope_type, payload_scope_value)

    # Validate against metadata / malformed host checks without requiring live DNS for internal/lab hosts
    val_url = f"https://{scope_value}/" if scope_type != ScopeType.URL_PATH else assessment.target_url
    val_result = TargetValidator().validate(val_url)
    for err in val_result.errors:
        if "metadata" in err.lower() or "unsupported scheme" in err.lower() or "invalid port" in err.lower():
            raise HTTPException(status_code=422, detail=err)

    scope_mgr = ScopeManager.from_assessment(assessment.scope_entries)
    check_status = classify_asset_scope(asset.asset_type, asset.asset_value, scope_mgr, is_primary=asset.is_primary)
    if check_status == AssetScopeStatus.EXCLUDED.value or asset.scope_status == AssetScopeStatus.EXCLUDED.value:
        raise HTTPException(
            status_code=409,
            detail="Asset is explicitly excluded from scope. Adjust exclusions before promoting.",
        )

    existing_entry = next(
        (
            e
            for e in assessment.scope_entries
            if e.is_allowed
            and getattr(e.scope_type, "value", e.scope_type) == scope_type.value
            and e.scope_value.lower().rstrip(".") == scope_value.lower().rstrip(".")
        ),
        None,
    )
    if existing_entry is None:
        safe_notes = _sanitize_text(notes)[:500] if notes else None
        desc_parts = [f"Promoted from candidate asset {asset.id} by {operator}"]
        if safe_notes:
            desc_parts.append(safe_notes)
        existing_entry = ScopeEntry(
            assessment_id=assessment.id,
            scope_type=scope_type,
            scope_value=scope_value,
            is_allowed=True,
            description=" — ".join(desc_parts),
        )
        db.add(existing_entry)
        await db.flush()
        assessment.scope_entries.append(existing_entry)

    now = datetime.now(UTC)
    asset.scope_status = AssetScopeStatus.PROMOTED.value
    asset.scope_entry_id = existing_entry.id
    asset.promoted_at = now
    asset.promoted_by = operator
    asset.promotion_notes = _sanitize_text(notes)[:1000] if notes else None
    if asset.scan_status == "skipped_scope":
        asset.scan_status = "not_scanned"

    # Re-evaluate sibling/child assets classification against updated scope rules (never creates extra ScopeEntries)
    reclassified = (
        await _reclassify_assessment_assets(db, assessment, exclude_asset_ids={asset.id})
        if reclassify_siblings
        else 0
    )

    await db.flush()
    phase_note = " (mid-scan)" if mid_scan else ""
    await EventManager(db, assessment.id).log(
        "asset_scope_promoted",
        f"Promoted asset {asset.asset_value} to scope ({scope_type.value}:{scope_value}) by {operator}{phase_note}",
    )

    resp_note = (
        "Promoted while assessment is running. Historical scope_snapshot remains immutable; "
        "newly authorized assets are probed and picked up at the next phase boundary."
        if mid_scan
        else "Historical scope_snapshot remains immutable. Create a follow-up assessment to scan newly promoted assets."
    )
    ep_c, t_c, hp_c = await _asset_counts(db, assessment.id, [asset.id])
    return PromotionResponse(
        asset=_serialize_asset(asset, ep_c, t_c, hp_c),
        scope_entry_id=existing_entry.id,
        scope_type=scope_type.value,
        scope_value=scope_value,
        reclassified_siblings=reclassified,
        note=resp_note,
    )


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@router.get("/assessments/{assessment_id}/assets", response_model=list[AssetResponse])
async def list_assets(
    assessment_id: str,
    asset_type: str | None = Query(default=None),
    scope_status: str | None = Query(default=None),
    scan_status: str | None = Query(default=None),
    parent_asset_id: str | None = Query(default=None),
    is_primary: bool | None = Query(default=None),
    search: str | None = Query(default=None),
    sort: str = Query(default="exposure_desc"),
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=200, ge=1, le=1000),
    db: AsyncSession = Depends(get_db),
) -> list[AssetResponse]:
    repo = AssessmentRepository(db)
    if not await repo.get_by_id(assessment_id):
        raise HTTPException(status_code=404, detail="Assessment not found")

    q = select(Asset).where(Asset.assessment_id == assessment_id)
    if asset_type:
        q = q.where(Asset.asset_type == asset_type)
    if scope_status:
        q = q.where(Asset.scope_status == scope_status)
    if scan_status:
        q = q.where(Asset.scan_status == scan_status)
    if parent_asset_id:
        q = q.where(Asset.parent_asset_id == parent_asset_id)
    if is_primary is not None:
        q = q.where(Asset.is_primary.is_(is_primary))
    if search:
        term = f"%{search.strip()}%"
        q = q.where(or_(Asset.asset_value.ilike(term), Asset.host.ilike(term), Asset.title.ilike(term)))

    if sort == "discovered_at":
        q = q.order_by(asc(Asset.discovered_at), asc(Asset.id))
    else:
        q = q.order_by(desc(Asset.is_primary), desc(Asset.exposure_score), asc(Asset.asset_value), asc(Asset.id))

    rows = list((await db.execute(q.offset(skip).limit(limit))).scalars().all())
    ep_c, t_c, hp_c = await _asset_counts(db, assessment_id, [a.id for a in rows])
    return [_serialize_asset(a, ep_c, t_c, hp_c) for a in rows]


@router.post("/assessments/{assessment_id}/assets/promote-bulk", response_model=BulkPromotionResponse)
async def promote_assets_bulk(
    assessment_id: str,
    payload: BulkPromoteRequest,
    operator: str = Depends(require_auth),
    db: AsyncSession = Depends(get_db),
) -> BulkPromotionResponse:
    repo = AssessmentRepository(db)
    assessment = await repo.get_by_id(assessment_id)
    if not assessment:
        raise HTTPException(status_code=404, detail="Assessment not found")

    unique_ids = list(dict.fromkeys(payload.asset_ids))
    results: list[PromotionResponse] = []
    for aid in unique_ids:
        asset = (
            await db.execute(
                select(Asset).where(Asset.id == aid, Asset.assessment_id == assessment_id)
            )
        ).scalar_one_or_none()
        if asset is None:
            raise HTTPException(status_code=404, detail=f"Asset not found: {aid}")
        results.append(
            await _promote_single_asset(
                db,
                assessment,
                asset,
                payload.scope_type,
                None,
                payload.notes,
                operator,
                reclassify_siblings=False,
            )
        )
    reclassified = await _reclassify_assessment_assets(
        db,
        assessment,
        exclude_asset_ids=set(unique_ids),
    )
    if reclassified and results:
        results[-1].reclassified_siblings = reclassified
    await db.flush()
    return BulkPromotionResponse(promoted_count=len(results), results=results)


@router.get("/assessments/{assessment_id}/assets/{asset_id}", response_model=AssetDetailResponse)
async def get_asset_detail(
    assessment_id: str,
    asset_id: str,
    db: AsyncSession = Depends(get_db),
) -> AssetDetailResponse:
    asset = (
        await db.execute(
            select(Asset).where(Asset.id == asset_id, Asset.assessment_id == assessment_id)
        )
    ).scalar_one_or_none()
    if asset is None:
        raise HTTPException(status_code=404, detail="Asset not found")

    parent = (
        await db.execute(
            select(Asset).where(Asset.id == asset.parent_asset_id, Asset.assessment_id == assessment_id)
        )
    ).scalar_one_or_none() if asset.parent_asset_id else None
    children = list(
        (
            await db.execute(
                select(Asset)
                .where(Asset.assessment_id == assessment_id, Asset.parent_asset_id == asset.id)
                .order_by(desc(Asset.exposure_score), asc(Asset.asset_value))
            )
        ).scalars().all()
    )
    all_ids = [asset.id] + ([parent.id] if parent else []) + [c.id for c in children]
    ep_c, t_c, hp_c = await _asset_counts(db, assessment_id, all_ids)

    techs = list(
        (
            await db.execute(
                select(Technology)
                .where(Technology.assessment_id == assessment_id, Technology.asset_id == asset.id)
                .order_by(asc(Technology.technology_name))
            )
        ).scalars().all()
    )
    tech_responses = [
        TechnologyResponse.model_validate(t).model_copy(update={"asset_value": asset.asset_value})
        for t in techs
    ]
    top_eps = list(
        (
            await db.execute(
                select(Endpoint)
                .where(Endpoint.assessment_id == assessment_id, Endpoint.asset_id == asset.id)
                .order_by(desc(Endpoint.priority_score), asc(Endpoint.path))
                .limit(25)
            )
        ).scalars().all()
    )
    return AssetDetailResponse(
        asset=_serialize_asset(asset, ep_c, t_c, hp_c),
        parent=_serialize_asset(parent, ep_c, t_c, hp_c) if parent else None,
        children=[_serialize_asset(c, ep_c, t_c, hp_c) for c in children],
        technologies=tech_responses,
        top_endpoints=await _serialize_endpoints(db, assessment_id, top_eps),
    )


@router.post("/assessments/{assessment_id}/assets/{asset_id}/promote", response_model=PromotionResponse)
async def promote_asset(
    assessment_id: str,
    asset_id: str,
    payload: PromoteAssetRequest,
    operator: str = Depends(require_auth),
    db: AsyncSession = Depends(get_db),
) -> PromotionResponse:
    repo = AssessmentRepository(db)
    assessment = await repo.get_by_id(assessment_id)
    if not assessment:
        raise HTTPException(status_code=404, detail="Assessment not found")
    asset = (
        await db.execute(
            select(Asset).where(Asset.id == asset_id, Asset.assessment_id == assessment_id)
        )
    ).scalar_one_or_none()
    if asset is None:
        raise HTTPException(status_code=404, detail="Asset not found")
    return await _promote_single_asset(
        db,
        assessment,
        asset,
        payload.scope_type,
        payload.scope_value,
        payload.notes,
        operator,
    )


@router.post("/assessments/{assessment_id}/assets/{asset_id}/reject", response_model=AssetResponse)
async def reject_asset(
    assessment_id: str,
    asset_id: str,
    payload: RejectAssetRequest,
    operator: str = Depends(require_auth),
    db: AsyncSession = Depends(get_db),
) -> AssetResponse:
    repo = AssessmentRepository(db)
    assessment = await repo.get_by_id(assessment_id)
    if not assessment:
        raise HTTPException(status_code=404, detail="Assessment not found")
    if assessment.status == AssessmentStatus.RUNNING:
        raise HTTPException(status_code=409, detail="Cannot update asset scope while an assessment is running")
    asset = (
        await db.execute(
            select(Asset).where(Asset.id == asset_id, Asset.assessment_id == assessment_id)
        )
    ).scalar_one_or_none()
    if asset is None:
        raise HTTPException(status_code=404, detail="Asset not found")
    if asset.is_primary:
        raise HTTPException(status_code=422, detail="Cannot reject or exclude the primary target asset")

    if payload.create_exclusion:
        host = normalize_host(asset.host or "")
        if not host:
            _, host_p, _, _, _ = canonical_asset_identity(asset.asset_type, asset.asset_value)
            host = normalize_host(host_p or "")
        if host:
            exists = any(
                (not e.is_allowed or getattr(e.scope_type, "value", e.scope_type) == "exclusion")
                and e.scope_value.lower().rstrip(".") == host
                for e in assessment.scope_entries
            )
            if not exists:
                db.add(
                    ScopeEntry(
                        assessment_id=assessment_id,
                        scope_type=ScopeType.EXCLUSION,
                        scope_value=host,
                        is_allowed=False,
                        description=f"Excluded from candidate asset {asset.id} by {operator}",
                    )
                )
        asset.scope_status = AssetScopeStatus.EXCLUDED.value
    else:
        asset.scope_status = AssetScopeStatus.REJECTED.value

    asset.promotion_notes = _sanitize_text(payload.notes)[:1000] if payload.notes else asset.promotion_notes
    asset.scan_status = "skipped_scope"
    await db.flush()
    await EventManager(db, assessment_id).log(
        "asset_scope_rejected",
        f"Marked asset {asset.asset_value} as {asset.scope_status} by {operator}",
    )
    ep_c, t_c, hp_c = await _asset_counts(db, assessment_id, [asset.id])
    return _serialize_asset(asset, ep_c, t_c, hp_c)


@router.get("/assessments/{assessment_id}/endpoints", response_model=list[EndpointResponse])
async def list_endpoints(
    assessment_id: str,
    asset_id: str | None = Query(default=None),
    method: str | None = Query(default=None),
    priority_tier: str | None = Query(default=None),
    min_priority: int | None = Query(default=None, ge=0, le=100),
    endpoint_category: str | None = Query(default=None),
    has_params: bool | None = Query(default=None),
    is_api: bool | None = Query(default=None),
    is_form: bool | None = Query(default=None),
    auth_required: bool | None = Query(default=None),
    discovery_source: str | None = Query(default=None),
    search: str | None = Query(default=None),
    sort: str = Query(default="priority_desc"),
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=500, ge=1, le=2000),
    db: AsyncSession = Depends(get_db),
) -> list[EndpointResponse]:
    repo = AssessmentRepository(db)
    if not await repo.get_by_id(assessment_id):
        raise HTTPException(status_code=404, detail="Assessment not found")

    q = select(Endpoint).where(Endpoint.assessment_id == assessment_id)
    if asset_id:
        q = q.where(Endpoint.asset_id == asset_id)
    if method:
        q = q.where(Endpoint.http_method == method.upper())
    if priority_tier:
        q = q.where(Endpoint.priority_tier == priority_tier.lower())
    if min_priority is not None:
        q = q.where(Endpoint.priority_score >= min_priority)
    if endpoint_category:
        q = q.where(Endpoint.endpoint_category == endpoint_category.lower())
    if has_params is not None:
        q = q.where(Endpoint.has_params.is_(has_params))
    if is_api is not None:
        q = q.where(Endpoint.is_api.is_(is_api))
    if is_form is not None:
        q = q.where(Endpoint.is_form.is_(is_form))
    if auth_required is not None:
        q = q.where(Endpoint.authentication_required.is_(auth_required))
    if discovery_source:
        q = q.where(Endpoint.discovery_source == discovery_source)
    if search:
        term = f"%{search.strip()}%"
        q = q.where(or_(Endpoint.url.ilike(term), Endpoint.path.ilike(term)))

    if sort == "discovered_at":
        q = q.order_by(asc(Endpoint.discovered_at), asc(Endpoint.id))
    elif sort == "path":
        q = q.order_by(asc(Endpoint.path), asc(Endpoint.http_method), asc(Endpoint.id))
    else:
        q = q.order_by(desc(Endpoint.priority_score), asc(Endpoint.discovered_at), asc(Endpoint.id))

    rows = list((await db.execute(q.offset(skip).limit(limit))).scalars().all())
    return await _serialize_endpoints(db, assessment_id, rows)


@router.post("/assessments/{assessment_id}/endpoints/reprioritize", response_model=ReprioritizeResponse)
async def reprioritize_endpoints(
    assessment_id: str,
    db: AsyncSession = Depends(get_db),
) -> ReprioritizeResponse:
    repo = AssessmentRepository(db)
    if not await repo.get_by_id(assessment_id):
        raise HTTPException(status_code=404, detail="Assessment not found")
    res = await reprioritize_assessment_endpoints(db, assessment_id)
    return ReprioritizeResponse(assessment_id=assessment_id, **res)


@router.get("/assessments/{assessment_id}/technologies", response_model=list[TechnologyResponse])
async def list_technologies(
    assessment_id: str,
    asset_id: str | None = Query(default=None),
    category: str | None = Query(default=None),
    confidence: str | None = Query(default=None),
    detection_source: str | None = Query(default=None),
    search: str | None = Query(default=None),
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=200, ge=1, le=1000),
    db: AsyncSession = Depends(get_db),
) -> list[TechnologyResponse]:
    repo = AssessmentRepository(db)
    if not await repo.get_by_id(assessment_id):
        raise HTTPException(status_code=404, detail="Assessment not found")

    q = select(Technology).where(Technology.assessment_id == assessment_id)
    if asset_id:
        q = q.where(Technology.asset_id == asset_id)
    if category:
        q = q.where(Technology.category == category)
    if confidence:
        q = q.where(Technology.confidence == confidence.lower())
    if detection_source:
        q = q.where(Technology.detection_source == detection_source)
    if search:
        term = f"%{search.strip()}%"
        q = q.where(Technology.technology_name.ilike(term))

    techs = list(
        (await db.execute(q.order_by(asc(Technology.technology_name), asc(Technology.id)).offset(skip).limit(limit)))
        .scalars()
        .all()
    )
    if not techs:
        return []

    asset_ids = list({t.asset_id for t in techs if t.asset_id})
    asset_values: dict[str, str] = {}
    if asset_ids:
        a_rows = (
            await db.execute(select(Asset.id, Asset.asset_value).where(Asset.id.in_(asset_ids)))
        ).all()
        asset_values = {str(r[0]): str(r[1]) for r in a_rows}

    tech_ids = [t.id for t in techs]
    ep_link_rows = (
        await db.execute(
            select(EndpointTechnology.technology_id, func.count(EndpointTechnology.endpoint_id))
            .where(
                EndpointTechnology.assessment_id == assessment_id,
                EndpointTechnology.technology_id.in_(tech_ids),
            )
            .group_by(EndpointTechnology.technology_id)
        )
    ).all()
    ep_counts = {str(r[0]): int(r[1]) for r in ep_link_rows}

    out: list[TechnologyResponse] = []
    for t in techs:
        resp = TechnologyResponse.model_validate(t)
        resp.asset_value = asset_values.get(t.asset_id) if t.asset_id else None
        resp.endpoint_count = ep_counts.get(t.id, 0)
        out.append(resp)
    return out


@router.get("/assessments/{assessment_id}/attack-surface", response_model=AttackSurfaceResponse)
async def get_attack_surface(
    assessment_id: str,
    scope_status: str | None = Query(default=None),
    min_priority: int = Query(default=0, ge=0, le=100),
    asset_id: str | None = Query(default=None),
    max_nodes: int = Query(default=500, ge=25, le=1000),
    db: AsyncSession = Depends(get_db),
) -> AttackSurfaceResponse:
    """Return a bounded hierarchical Attack Surface graph projection for visualization."""
    repo = AssessmentRepository(db)
    if not await repo.get_by_id(assessment_id):
        raise HTTPException(status_code=404, detail="Assessment not found")

    summary = await _build_summary(db, assessment_id)
    aq = select(Asset).where(Asset.assessment_id == assessment_id)
    if scope_status:
        aq = aq.where(Asset.scope_status == scope_status)
    if asset_id:
        aq = aq.where(or_(Asset.id == asset_id, Asset.parent_asset_id == asset_id))
    assets = list(
        (await db.execute(aq.order_by(desc(Asset.is_primary), desc(Asset.exposure_score), asc(Asset.asset_value))))
        .scalars()
        .all()
    )

    nodes: list[SurfaceNode] = []
    edges: list[SurfaceEdge] = []
    truncated = False
    included_asset_ids: set[str] = set()

    for a in assets:
        if len(nodes) >= max_nodes:
            truncated = True
            break
        node_id = f"asset:{a.id}"
        included_asset_ids.add(a.id)
        nodes.append(
            SurfaceNode(
                id=node_id,
                node_type="asset",
                label=a.asset_value,
                asset_id=a.id,
                parent_id=f"asset:{a.parent_asset_id}" if a.parent_asset_id else None,
                scope_status=a.scope_status,
                scan_status=a.scan_status,
                asset_type=a.asset_type,
                score=int(a.exposure_score or 0),
                is_primary=bool(a.is_primary),
                metadata={
                    "host": a.host,
                    "port": a.port,
                    "scheme": a.scheme,
                    "status_code": a.status_code,
                    "reachable": a.reachable,
                    "resolved_ips": a.resolved_ips or [],
                    "canonical_name": a.canonical_name,
                },
            )
        )

    for a in assets:
        if a.id in included_asset_ids and a.parent_asset_id and a.parent_asset_id in included_asset_ids:
            edges.append(
                SurfaceEdge(
                    source=f"asset:{a.parent_asset_id}",
                    target=f"asset:{a.id}",
                    edge_type="contains",
                )
            )

    if included_asset_ids:
        # Cluster endpoints by (asset_id, endpoint_category) so large crawls remain readable
        ep_rows = (
            await db.execute(
                select(
                    Endpoint.asset_id,
                    Endpoint.endpoint_category,
                    func.count(Endpoint.id),
                    func.max(Endpoint.priority_score),
                )
                .where(
                    Endpoint.assessment_id == assessment_id,
                    Endpoint.asset_id.in_(included_asset_ids),
                    Endpoint.priority_score >= min_priority,
                )
                .group_by(Endpoint.asset_id, Endpoint.endpoint_category)
            )
        ).all()
        for aid_val, cat, cnt, max_score in ep_rows:
            if len(nodes) >= max_nodes:
                truncated = True
                break
            c_name = str(cat or "general")
            ms = int(max_score or 0)
            tier = "critical" if ms >= 80 else ("high" if ms >= 60 else ("medium" if ms >= 35 else "low"))
            cid = f"cluster:{aid_val}:{c_name}"
            nodes.append(
                SurfaceNode(
                    id=cid,
                    node_type="endpoint_cluster",
                    label=f"{c_name.replace('_', ' ')} ({int(cnt)})",
                    asset_id=str(aid_val),
                    parent_id=f"asset:{aid_val}",
                    category=c_name,
                    score=ms,
                    priority_tier=tier,
                    count=int(cnt),
                )
            )
            edges.append(SurfaceEdge(source=f"asset:{aid_val}", target=cid, edge_type="exposes"))

        tech_rows = list(
            (
                await db.execute(
                    select(Technology)
                    .where(
                        Technology.assessment_id == assessment_id,
                        Technology.asset_id.in_(included_asset_ids),
                    )
                    .order_by(asc(Technology.technology_name))
                )
            ).scalars().all()
        )
        for t in tech_rows:
            if len(nodes) >= max_nodes:
                truncated = True
                break
            tid = f"tech:{t.id}"
            label = f"{t.technology_name} {t.version}".strip() if t.version else t.technology_name
            nodes.append(
                SurfaceNode(
                    id=tid,
                    node_type="technology",
                    label=label,
                    asset_id=t.asset_id,
                    parent_id=f"asset:{t.asset_id}" if t.asset_id else None,
                    category=t.category or "Unknown",
                    metadata={"confidence": t.confidence, "detection_source": t.detection_source},
                )
            )
            if t.asset_id:
                edges.append(SurfaceEdge(source=f"asset:{t.asset_id}", target=tid, edge_type="runs"))

    return AttackSurfaceResponse(
        assessment_id=assessment_id,
        summary=summary,
        nodes=nodes,
        edges=edges,
        truncated=truncated,
        max_nodes=max_nodes,
    )


class CoverageEntryResponse(BaseModel):
    id: str
    assessment_id: str
    standard: str
    standard_version: str
    category_id: str
    category_name: str
    coverage_status: str
    testing_method: str | None
    notes: str | None
    updated_at: datetime
    model_config = {"from_attributes": True}


@router.get("/assessments/{assessment_id}/coverage", response_model=list[CoverageEntryResponse])
async def list_coverage(
    assessment_id: str,
    db: AsyncSession = Depends(get_db),
) -> list[CoverageEntryResponse]:
    """Return OWASP coverage entries for an assessment."""
    repo = AssessmentRepository(db)
    if not await repo.get_by_id(assessment_id):
        raise HTTPException(status_code=404, detail="Assessment not found")

    result = await db.execute(
        select(CoverageEntry)
        .where(CoverageEntry.assessment_id == assessment_id)
        .order_by(CoverageEntry.standard, CoverageEntry.category_id)
    )
    return [CoverageEntryResponse.model_validate(e) for e in result.scalars().all()]


@router.get("/assessments/{assessment_id}/recon-summary", response_model=ReconSummaryResponse)
async def recon_summary(
    assessment_id: str,
    db: AsyncSession = Depends(get_db),
) -> ReconSummaryResponse:
    repo = AssessmentRepository(db)
    if not await repo.get_by_id(assessment_id):
        raise HTTPException(status_code=404, detail="Assessment not found")
    return await _build_summary(db, assessment_id)

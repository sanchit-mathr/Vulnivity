"""Pydantic schemas for canonical attack surface, prioritization, and scope promotion APIs."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_serializer

from backend.api.display import display_location


class InventoryRecord(BaseModel):
    evidence: str | None

    @field_serializer("evidence")
    def hide_unreviewed_text(self, value: str | None) -> str | None:
        return "Withheld" if value else None


class ParameterMetadataItem(BaseModel):
    name: str
    locations: list[str] = Field(default_factory=list)
    risk_tags: list[str] = Field(default_factory=list)


class PriorityReasonItem(BaseModel):
    factor: str
    weight: int
    reason: str


class LinkedTechnologyChip(BaseModel):
    id: str
    technology_name: str
    version: str | None = None
    category: str | None = None
    detection_source: str | None = None


class AssetResponse(InventoryRecord):
    id: str
    assessment_id: str
    asset_type: str
    asset_value: str
    canonical_key: str | None = None
    host: str | None = None
    port: int | None = None
    scheme: str | None = None
    parent_asset_id: str | None = None
    scope_status: str = "candidate"
    scope_entry_id: str | None = None
    is_primary: bool = False
    reachable: bool | None = None
    status_code: int | None = None
    title: str | None = None
    webserver: str | None = None
    resolved_ips: list[str] | None = None
    canonical_name: str | None = None
    discovery_source: str | None = None
    discovery_sources: list[str] | None = None
    confidence: str | None = None
    exposure_score: int = 0
    scan_status: str = "not_scanned"
    last_scanned_at: datetime | None = None
    promoted_at: datetime | None = None
    promoted_by: str | None = None
    promotion_notes: str | None = None
    discovered_at: datetime
    endpoint_count: int = 0
    technology_count: int = 0
    high_priority_endpoint_count: int = 0
    model_config = ConfigDict(from_attributes=True)

    @field_serializer("asset_value")
    def location(self, value: str) -> str:
        return display_location(value) or value


class EndpointResponse(BaseModel):
    id: str
    assessment_id: str
    asset_id: str | None = None
    asset_value: str | None = None
    url: str
    canonical_url: str | None = None
    path: str
    http_method: str
    parameters: dict | None = None
    parameter_metadata: list[ParameterMetadataItem] | None = None
    content_type: str | None = None
    authentication_required: bool | None = None
    auth_inference_source: str | None = None
    discovery_source: str | None = None
    discovery_sources: list[str] | None = None
    discovered_from_url: str | None = None
    endpoint_category: str | None = None
    priority_score: int = 0
    priority_tier: str = "low"
    priority_reasons: list[PriorityReasonItem] | None = None
    is_api: bool = False
    is_form: bool = False
    has_params: bool = False
    status_code: int | None = None
    discovered_at: datetime
    last_seen_at: datetime | None = None
    technologies: list[LinkedTechnologyChip] = Field(default_factory=list)
    model_config = ConfigDict(from_attributes=True)

    @field_serializer("url", "path", "canonical_url", "discovered_from_url", "asset_value")
    def location(self, value: str | None) -> str | None:
        return display_location(value) if value else value

    @field_serializer("parameters")
    def names_only(self, value: dict | None) -> dict | None:
        return {key: "[hidden]" for key in value} if value else value


class TechnologyResponse(InventoryRecord):
    id: str
    assessment_id: str
    asset_id: str | None = None
    asset_value: str | None = None
    technology_name: str
    normalized_name: str | None = None
    category: str | None = None
    version: str | None = None
    detection_source: str | None = None
    detection_sources: list[str] | None = None
    confidence: str | None = None
    detected_at: datetime
    last_seen_at: datetime | None = None
    endpoint_count: int = 0
    model_config = ConfigDict(from_attributes=True)

    @field_serializer("asset_value")
    def asset_loc(self, value: str | None) -> str | None:
        return display_location(value) if value else value


class ReconSummaryResponse(BaseModel):
    assessment_id: str
    assets_total: int
    endpoints_total: int
    technologies_total: int
    asset_types: dict[str, int]
    top_technologies: list[str]
    scope_status_counts: dict[str, int] = Field(default_factory=dict)
    endpoint_priority_counts: dict[str, int] = Field(default_factory=dict)
    endpoint_category_counts: dict[str, int] = Field(default_factory=dict)
    asset_scan_status_counts: dict[str, int] = Field(default_factory=dict)
    candidates_pending_review: int = 0
    orphaned_endpoints: int = 0
    orphaned_technologies: int = 0
    truncated_by_cap: int = 0


class AssetDetailResponse(BaseModel):
    asset: AssetResponse
    parent: AssetResponse | None = None
    children: list[AssetResponse] = Field(default_factory=list)
    technologies: list[TechnologyResponse] = Field(default_factory=list)
    top_endpoints: list[EndpointResponse] = Field(default_factory=list)


class SurfaceNode(BaseModel):
    id: str
    node_type: Literal["asset", "endpoint_cluster", "technology"]
    label: str
    asset_id: str | None = None
    parent_id: str | None = None
    scope_status: str | None = None
    scan_status: str | None = None
    asset_type: str | None = None
    category: str | None = None
    score: int = 0
    priority_tier: str | None = None
    count: int = 1
    is_primary: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)


class SurfaceEdge(BaseModel):
    source: str
    target: str
    edge_type: Literal["contains", "exposes", "runs", "resolves_to", "uses_tech"]


class AttackSurfaceResponse(BaseModel):
    assessment_id: str
    summary: ReconSummaryResponse
    nodes: list[SurfaceNode]
    edges: list[SurfaceEdge]
    truncated: bool = False
    max_nodes: int = 500


class PromoteAssetRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    confirm_authorization: Literal[True]
    scope_type: Literal["hostname", "domain", "ip_address", "url_path"] | None = None
    scope_value: Annotated[str, Field(min_length=1, max_length=1024)] | None = None
    notes: Annotated[str, Field(max_length=1000)] | None = None


class RejectAssetRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    create_exclusion: bool = False
    notes: Annotated[str, Field(max_length=1000)] | None = None


class BulkPromoteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    asset_ids: Annotated[list[str], Field(min_length=1, max_length=200)]
    confirm_authorization: Literal[True]
    scope_type: Literal["hostname", "domain", "ip_address", "url_path"] | None = None
    notes: Annotated[str, Field(max_length=1000)] | None = None


class PromotionResponse(BaseModel):
    asset: AssetResponse
    scope_entry_id: str | None = None
    scope_type: str | None = None
    scope_value: str | None = None
    reclassified_siblings: int = 0
    note: str = "Historical scope_snapshot remains immutable. Create a follow-up assessment to scan newly promoted assets."


class BulkPromotionResponse(BaseModel):
    promoted_count: int
    results: list[PromotionResponse]


class ReprioritizeResponse(BaseModel):
    assessment_id: str
    assets_updated: int
    endpoints_reprioritized: int
    priority_counts: dict[str, int]

import { api } from './api'

export type ScopeStatus = 'in_scope' | 'candidate' | 'promoted' | 'out_of_scope' | 'excluded' | 'rejected'
export type ScanStatus = 'not_scanned' | 'scanned' | 'partial' | 'skipped_cap' | 'skipped_scope' | 'failed'
export type PriorityTier = 'critical' | 'high' | 'medium' | 'low'

export interface ParameterMetadataItem {
  name: string
  locations: string[]
  risk_tags: string[]
}

export interface PriorityReasonItem {
  factor: string
  weight: number
  reason: string
}

export interface LinkedTechnologyChip {
  id: string
  technology_name: string
  version: string | null
  category: string | null
  detection_source: string | null
}

export interface Asset {
  id: string
  assessment_id: string
  asset_type: string
  asset_value: string
  canonical_key: string | null
  host: string | null
  port: number | null
  scheme: string | null
  parent_asset_id: string | null
  scope_status: ScopeStatus
  scope_entry_id: string | null
  is_primary: boolean
  reachable: boolean | null
  status_code: number | null
  title: string | null
  webserver: string | null
  resolved_ips: string[] | null
  canonical_name: string | null
  discovery_source: string | null
  discovery_sources: string[] | null
  confidence: string | null
  evidence: string | null
  exposure_score: number
  scan_status: ScanStatus
  last_scanned_at: string | null
  promoted_at: string | null
  promoted_by: string | null
  promotion_notes: string | null
  discovered_at: string
  endpoint_count: number
  technology_count: number
  high_priority_endpoint_count: number
}

export interface DiscoveredEndpoint {
  id: string
  assessment_id: string
  asset_id: string | null
  asset_value: string | null
  url: string
  canonical_url: string | null
  path: string
  http_method: string
  parameters: Record<string, string> | null
  parameter_metadata: ParameterMetadataItem[] | null
  content_type: string | null
  authentication_required: boolean | null
  auth_inference_source: string | null
  discovery_source: string | null
  discovery_sources: string[] | null
  discovered_from_url: string | null
  endpoint_category: string | null
  priority_score: number
  priority_tier: PriorityTier
  priority_reasons: PriorityReasonItem[] | null
  is_api: boolean
  is_form: boolean
  has_params: boolean
  status_code: number | null
  discovered_at: string
  last_seen_at: string | null
  technologies: LinkedTechnologyChip[]
}

export interface Technology {
  id: string
  assessment_id: string
  asset_id: string | null
  asset_value: string | null
  technology_name: string
  normalized_name: string | null
  category: string | null
  version: string | null
  detection_source: string | null
  detection_sources: string[] | null
  confidence: string | null
  evidence: string | null
  detected_at: string
  last_seen_at: string | null
  endpoint_count: number
}

export interface ReconSummary {
  assessment_id: string
  assets_total: number
  endpoints_total: number
  technologies_total: number
  asset_types: Record<string, number>
  top_technologies: string[]
  scope_status_counts: Record<string, number>
  endpoint_priority_counts: Record<string, number>
  endpoint_category_counts: Record<string, number>
  asset_scan_status_counts: Record<string, number>
  candidates_pending_review: number
  orphaned_endpoints: number
  orphaned_technologies: number
  truncated_by_cap: number
}

export interface AssetDetailResponse {
  asset: Asset
  parent: Asset | null
  children: Asset[]
  technologies: Technology[]
  top_endpoints: DiscoveredEndpoint[]
}

export interface SurfaceNode {
  id: string
  node_type: 'asset' | 'endpoint_cluster' | 'technology'
  label: string
  asset_id: string | null
  parent_id: string | null
  scope_status: ScopeStatus | null
  scan_status: ScanStatus | null
  asset_type: string | null
  category: string | null
  score: number
  priority_tier: PriorityTier | null
  count: number
  is_primary: boolean
  metadata: Record<string, unknown>
}

export interface SurfaceEdge {
  source: string
  target: string
  edge_type: 'contains' | 'exposes' | 'runs' | 'resolves_to' | 'uses_tech'
}

export interface AttackSurfaceResponse {
  assessment_id: string
  summary: ReconSummary
  nodes: SurfaceNode[]
  edges: SurfaceEdge[]
  truncated: boolean
  max_nodes: number
}

export interface PromoteAssetPayload {
  confirm_authorization: true
  scope_type?: 'hostname' | 'domain' | 'ip_address' | 'url_path'
  scope_value?: string
  notes?: string
}

export interface PromotionResponse {
  asset: Asset
  scope_entry_id: string | null
  scope_type: string | null
  scope_value: string | null
  reclassified_siblings: number
  note: string
}

export interface BulkPromotionResponse {
  promoted_count: number
  results: PromotionResponse[]
}

export interface ReprioritizeResponse {
  assessment_id: string
  assets_updated: number
  endpoints_reprioritized: number
  priority_counts: Record<string, number>
}

function buildQuery(params: Record<string, string | number | boolean | undefined | null>): string {
  const sp = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== '') {
      sp.set(k, String(v))
    }
  }
  const qs = sp.toString()
  return qs ? `?${qs}` : ''
}

export interface AssetQuery {
  asset_type?: string
  scope_status?: string
  scan_status?: string
  search?: string
  sort?: 'exposure_desc' | 'discovered_at'
}

export interface EndpointQuery {
  asset_id?: string
  method?: string
  priority_tier?: string
  min_priority?: number
  endpoint_category?: string
  has_params?: boolean
  is_api?: boolean
  is_form?: boolean
  auth_required?: boolean
  discovery_source?: string
  search?: string
  sort?: 'priority_desc' | 'discovered_at' | 'path'
}

export interface TechnologyQuery {
  asset_id?: string
  category?: string
  confidence?: string
  search?: string
}

export const reconService = {
  assets(id: string, skip: number, limit: number, query: AssetQuery = {}) {
    return api.get<Asset[]>(`/assessments/${id}/assets${buildQuery({ skip, limit, ...query })}`)
  },
  assetDetail(id: string, assetId: string) {
    return api.get<AssetDetailResponse>(`/assessments/${id}/assets/${assetId}`)
  },
  endpoints(id: string, skip: number, limit: number, query: EndpointQuery = {}) {
    return api.get<DiscoveredEndpoint[]>(`/assessments/${id}/endpoints${buildQuery({ skip, limit, ...query })}`)
  },
  technologies(id: string, skip: number, limit: number, query: TechnologyQuery = {}) {
    return api.get<Technology[]>(`/assessments/${id}/technologies${buildQuery({ skip, limit, ...query })}`)
  },
  summary(assessmentId: string) {
    return api.get<ReconSummary>(`/assessments/${assessmentId}/recon-summary`)
  },
  attackSurface(id: string, params: { scope_status?: string; min_priority?: number; asset_id?: string; max_nodes?: number } = {}) {
    return api.get<AttackSurfaceResponse>(`/assessments/${id}/attack-surface${buildQuery(params)}`)
  },
  promoteAsset(id: string, assetId: string, payload: PromoteAssetPayload) {
    return api.post<PromotionResponse>(`/assessments/${id}/assets/${assetId}/promote`, payload)
  },
  rejectAsset(id: string, assetId: string, payload: { create_exclusion?: boolean; notes?: string }) {
    return api.post<Asset>(`/assessments/${id}/assets/${assetId}/reject`, payload)
  },
  promoteBulk(id: string, assetIds: string[], scopeType?: 'hostname' | 'domain' | 'ip_address' | 'url_path', notes?: string) {
    return api.post<BulkPromotionResponse>(`/assessments/${id}/assets/promote-bulk`, {
      asset_ids: assetIds,
      confirm_authorization: true,
      ...(scopeType ? { scope_type: scopeType } : {}),
      ...(notes ? { notes } : {}),
    })
  },
  reprioritize(id: string) {
    return api.post<ReprioritizeResponse>(`/assessments/${id}/endpoints/reprioritize`, {})
  },
  createFollowUp(id: string) {
    return api.post<{ id: string; assessment_code: string }>(`/assessments/${id}/follow-up`, {})
  },
}

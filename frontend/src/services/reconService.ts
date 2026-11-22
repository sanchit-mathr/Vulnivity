import { api } from './api'

export interface Asset {
  id: string
  assessment_id: string
  asset_type: string
  asset_value: string
  discovery_source: string | null
  confidence: string | null
  evidence: string | null
  discovered_at: string
}

export interface DiscoveredEndpoint {
  id: string
  assessment_id: string
  url: string
  path: string
  http_method: string
  parameters: Record<string, string> | null
  content_type: string | null
  authentication_required: boolean | null
  discovery_source: string | null
  status_code: number | null
  discovered_at: string
}

export interface Technology {
  id: string
  assessment_id: string
  technology_name: string
  version: string | null
  detection_source: string | null
  confidence: string | null
  evidence: string | null
  detected_at: string
}

export interface ReconSummary {
  assessment_id: string
  assets_total: number
  endpoints_total: number
  technologies_total: number
  asset_types: Record<string, number>
  top_technologies: string[]
}

export const reconService = {
  assets(assessment_id: string, asset_type?: string) {
    const qs = asset_type ? `?asset_type=${encodeURIComponent(asset_type)}` : ''
    return api.get<Asset[]>(`/assessments/${assessment_id}/assets${qs}`)
  },
  endpoints(assessment_id: string, method?: string) {
    const qs = method ? `?method=${encodeURIComponent(method)}` : ''
    return api.get<DiscoveredEndpoint[]>(`/assessments/${assessment_id}/endpoints${qs}`)
  },
  technologies(assessment_id: string) {
    return api.get<Technology[]>(`/assessments/${assessment_id}/technologies`)
  },
  summary(assessment_id: string) {
    return api.get<ReconSummary>(`/assessments/${assessment_id}/recon-summary`)
  },
}

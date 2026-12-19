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
  assets(id: string, skip: number, limit: number) {
    return api.get<Asset[]>(`/assessments/${id}/assets?skip=${skip}&limit=${limit}`)
  },
  endpoints(id: string, skip: number, limit: number) {
    return api.get<DiscoveredEndpoint[]>(`/assessments/${id}/endpoints?skip=${skip}&limit=${limit}`)
  },
  technologies(id: string, skip: number, limit: number) {
    return api.get<Technology[]>(`/assessments/${id}/technologies?skip=${skip}&limit=${limit}`)
  },
  summary(assessment_id: string) {
    return api.get<ReconSummary>(`/assessments/${assessment_id}/recon-summary`)
  },
}

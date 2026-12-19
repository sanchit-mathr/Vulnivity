import { api } from './api'
import type {
  Finding,
  PaginatedResponse,
  SeverityStats,
  Severity,
  ValidationStatus,
} from '../types'

export const findingService = {
  list(params?: {
    assessment_id?: string
    severity?: Severity
    validation_status?: ValidationStatus
    search?: string
    category?: string
    source?: string
    asset?: string
    endpoint?: string
    skip?: number
    limit?: number
  }) {
    const qs = new URLSearchParams()
    if (params?.assessment_id) qs.set('assessment_id', params.assessment_id)
    if (params?.severity) qs.set('severity', params.severity)
    if (params?.validation_status) qs.set('validation_status', params.validation_status)
    for (const key of ['search', 'category', 'source', 'asset', 'endpoint'] as const) {
      const value = params?.[key]?.trim()
      if (value) qs.set(key, value)
    }
    if (params?.skip !== undefined) qs.set('skip', String(params.skip))
    if (params?.limit !== undefined) qs.set('limit', String(params.limit))
    const query = qs.toString() ? `?${qs}` : ''
    return api.get<PaginatedResponse<Finding>>(`/findings${query}`)
  },

  get(id: string) {
    return api.get<Finding>(`/findings/${id}`)
  },

  create(data: Partial<Finding> & { assessment_id: string; title: string }) {
    return api.post<Finding>('/findings', data)
  },

  update(id: string, data: Partial<Finding> & Record<string, unknown>) {
    return api.patch<Finding>(`/findings/${id}`, data)
  },

  delete(id: string) {
    return api.delete<{ message: string }>(`/findings/${id}`)
  },

  severityStats(assessment_id?: string) {
    const qs = assessment_id ? `?assessment_id=${assessment_id}` : ''
    return api.get<SeverityStats>(`/findings/severity-stats${qs}`)
  },

  validate(id: string, validation_status: ValidationStatus, notes?: string, reviewer?: string) {
    const qs = new URLSearchParams({ validation_status })
    if (notes) qs.set('notes', notes)
    if (reviewer) qs.set('reviewer', reviewer)
    return api.post<Finding>(`/findings/${id}/validate?${qs}`)
  },
}

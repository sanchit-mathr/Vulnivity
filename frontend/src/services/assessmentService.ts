import { api } from './api'
import type {
  Assessment,
  AssessmentCreate,
  AssessmentStats,
  PaginatedResponse,
} from '../types'

export const assessmentService = {
  list(params?: { skip?: number; limit?: number; status?: string }) {
    const qs = new URLSearchParams()
    if (params?.skip !== undefined) qs.set('skip', String(params.skip))
    if (params?.limit !== undefined) qs.set('limit', String(params.limit))
    if (params?.status) qs.set('status', params.status)
    const query = qs.toString() ? `?${qs}` : ''
    return api.get<PaginatedResponse<Assessment>>(`/assessments${query}`)
  },

  get(id: string) {
    return api.get<Assessment>(`/assessments/${id}`)
  },

  create(data: AssessmentCreate) {
    return api.post<Assessment>('/assessments', data)
  },

  update(id: string, data: Partial<AssessmentCreate>) {
    return api.patch<Assessment>(`/assessments/${id}`, data)
  },

  delete(id: string) {
    return api.delete<{ message: string }>(`/assessments/${id}`)
  },

  stats() {
    return api.get<AssessmentStats>('/assessments/stats')
  },

  startScan(id: string) {
    return api.post<{ message: string; job_id: string }>(`/assessments/${id}/scans`)
  },

  createFollowUp(id: string) {
    return api.post<Assessment>(`/assessments/${id}/follow-up`, {})
  },

  getScanJobs(id: string) {
    return api.get<{ assessment_id: string; jobs: unknown[] }>(`/assessments/${id}/scans`)
  },

  addScope(id: string, entry: { scope_type: string; scope_value: string; is_allowed: boolean; description?: string }) {
    return api.post<import('../types').ScopeEntry>(`/assessments/${id}/scope`, entry)
  },

  removeScope(id: string, entryId: string) {
    return api.delete<{ message: string }>(`/assessments/${id}/scope/${entryId}`)
  },
}

import { useEffect, useState } from 'react'
import { useSearchParams, Link } from 'react-router-dom'
import { Search, Bug, ChevronDown, ChevronRight, Plus } from 'lucide-react'
import { apiDate } from '../services/api'
import { findingService } from '../services/findingService'
import type { Finding, Severity, ValidationStatus } from '../types'
import SeverityBadge from '../components/common/SeverityBadge'
import StatusBadge from '../components/common/StatusBadge'
import LoadingSpinner from '../components/common/LoadingSpinner'
import EmptyState from '../components/common/EmptyState'

export default function Findings() {
  const [searchParams] = useSearchParams()
  const assessmentFilter = searchParams.get('assessment_id') ?? undefined

  return <ReviewList key={assessmentFilter} assessmentFilter={assessmentFilter} />
}

const pageSize = 50

function ReviewList({ assessmentFilter }: { assessmentFilter?: string }) {
  const [page, setPage] = useState(0)
  const [total, setTotal] = useState(0)
  const [filters, setFilters] = useState({ category: '', source: '', asset: '', endpoint: '' })
  const [failed, setFailed] = useState(false)
  const [reload, refresh] = useState(0)
  const [saving, setSaving] = useState(false)
  const [saveFailed, setSaveFailed] = useState(false)
  const [findings, setFindings] = useState<Finding[]>([])
  const [loading, setLoading] = useState(true)
  const [search, setSearch] = useState('')
  const [severityFilter, setSeverityFilter] = useState<Severity | ''>('')
  const [statusFilter, setStatusFilter] = useState<ValidationStatus | ''>('')
  const [expanded, setExpanded] = useState<string | null>(null)

  useEffect(() => {
    setLoading(true)
    setFailed(false)
    let current = true
    const timer = setTimeout(() => {
      findingService.list({
        assessment_id: assessmentFilter,
        severity: severityFilter || undefined,
        validation_status: statusFilter || undefined,
        ...filters,
        search,
        skip: page * pageSize,
        limit: pageSize,
      }).then(data => {
        if (!current) return
        setTotal(data.total)
        setFindings(data.items)
        if (page && !data.items.length) setPage(Math.max(0, Math.ceil(data.total / pageSize) - 1))
      }).catch(() => {
        if (current) setFailed(true)
      }).finally(() => {
        if (current) setLoading(false)
      })
    }, 200)
    return () => { current = false; clearTimeout(timer) }
  }, [assessmentFilter, severityFilter, statusFilter, filters, search, page, reload])

  function navigatePage(next: number) {
    setLoading(true)
    setPage(next)
  }

  return (
    <div className="space-y-5">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-semibold text-white">Findings</h1>
          <p className="text-sm text-gray-500 mt-0.5">{loading || failed ? '' : total + (total === 1 ? ' matching finding' : ' matching findings')}</p>
        </div>
        <Link
          to={`/findings/new${assessmentFilter ? `?assessment_id=${assessmentFilter}` : ''}`}
          className="btn-primary flex items-center gap-2 text-sm"
        >
          <Plus size={15} /> Add Manual Finding
        </Link>
      </div>

      {/* Filters */}
      <div className="flex gap-3 flex-wrap" onChangeCapture={() => setPage(0)}>
        <div className="relative flex-1 min-w-48">
          <Search size={15} className="absolute left-3 top-1/2 -translate-y-1/2 text-gray-500" />
          <input
            className="input pl-9 text-sm"
            maxLength={512} placeholder="Search findings…"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
        <select
          className="input w-40 text-sm"
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value as Severity | '')}
        >
          <option value="">All severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
          <option value="informational">Informational</option>
        </select>
        <select
          className="input w-44 text-sm"
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value as ValidationStatus | '')}
        >
          <option value="">All statuses</option>
          <option value="potential">Potential</option>
          <option value="under_investigation">Under Investigation</option>
          <option value="confirmed">Confirmed</option>
          <option value="false_positive">False Positive</option>
          <option value="not_reproducible">Not Reproducible</option>
          <option value="accepted_risk">Accepted Risk</option>
        </select>
        {(['category', 'source', 'asset', 'endpoint'] as const).map(key => (
          <input key={key} className="input w-40 text-sm" maxLength={512}
            aria-label={key} placeholder={key[0].toUpperCase() + key.slice(1)}
            value={filters[key]} onChange={e => setFilters({ ...filters, [key]: e.target.value })} />
        ))}
      </div>

      {saveFailed && <p role="alert">Could not save the review status. Reload to check the saved value.</p>}
      {failed ? (
        <div role="alert">Could not load findings. <button className="btn-secondary" onClick={() => refresh(n => n + 1)}>Retry</button></div>
      ) : loading ? (
        <div className="flex justify-center py-16"><LoadingSpinner size={32} /></div>
      ) : findings.length === 0 ? (
        <EmptyState
          icon={Bug}
          title="No findings"
          description={
            Object.values(filters).some(Boolean) || search || severityFilter || statusFilter
              ? 'No findings match the current filters.'
              : 'No saved findings. Check assessment activity for execution status.'
          }
        />
      ) : (
        <div className="space-y-1.5">
          {findings.map((f) => (
            <div key={f.id} className="card p-0">
              {/* Header row */}
              <button
                className="w-full flex items-center gap-3 px-4 py-3 text-left hover:bg-surface-700 rounded-lg transition-colors"
                onClick={() => setExpanded(expanded === f.id ? null : f.id)}
              >
                <SeverityBadge severity={f.severity} />
                <span className="font-mono text-xs text-gray-500 w-20 flex-shrink-0">{f.finding_code}</span>
                <span className="flex-1 text-sm font-medium text-gray-200 truncate">{f.title}</span>
                <StatusBadge status={f.validation_status} />
                <span className="text-gray-500 ml-2 flex-shrink-0">
                  {expanded === f.id ? <ChevronDown size={15} /> : <ChevronRight size={15} />}
                </span>
              </button>

              {/* Expanded details */}
              {expanded === f.id && (
                <div className="border-t border-surface-600 px-4 py-4 space-y-3 text-sm">
                  <div className="grid grid-cols-2 gap-3">
                    <div>
                      <p className="text-gray-500 text-xs mb-0.5">Affected URL</p>
                      <p className="font-mono text-xs text-gray-300 break-all">{f.affected_endpoint ?? '—'}</p>
                    </div>
                    <div>
                      <p className="text-gray-500 text-xs mb-0.5">Discovered by</p>
                      <p className="text-gray-400 text-xs">{f.discovered_by ?? '—'}</p>
                    </div>
                    {f.owasp_mappings && f.owasp_mappings.length > 0 && (
                      <div>
                        <p className="text-gray-500 text-xs mb-0.5">OWASP</p>
                        <p className="text-gray-400 text-xs">{f.owasp_mappings.join(', ')}</p>
                      </div>
                    )}
                    {f.cwe_ids && f.cwe_ids.length > 0 && (
                      <div>
                        <p className="text-gray-500 text-xs mb-0.5">CWE</p>
                        <p className="text-gray-400 text-xs">{f.cwe_ids.join(', ')}</p>
                      </div>
                    )}
                  </div>

                  {f.description && (
                    <div>
                      <p className="text-gray-500 text-xs mb-0.5">Description</p>
                      <p className="text-gray-300 text-xs leading-relaxed">{f.description}</p>
                    </div>
                  )}

                  <div className="grid sm:grid-cols-2 gap-2 text-xs text-gray-300 break-words">
                    <span>Confidence: {f.confidence || 'Unspecified'}</span>
                    <span>Category: {f.vulnerability_type || 'Unspecified'}</span>
                    <span>Asset: {f.affected_asset || 'Unspecified'}</span>
                    <span>Recorded: {apiDate(f.created_at).toLocaleString()}</span>
                  </div>

                  <div className="flex gap-2 pt-1">
                    <Link to={`/findings/${f.id}`} className="btn-secondary text-xs py-1 px-2">
                      Full Detail
                    </Link>
                    <select
                      className="input text-xs py-1 w-48"
                      aria-label="Review status"
                      disabled={saving}
                      value={f.validation_status}
                      onChange={async (e) => {
                        setSaving(true)
                        setSaveFailed(false)
                        try {
                          await findingService.validate(f.id, e.target.value as ValidationStatus)
                          refresh(n => n + 1)
                        } catch {
                          setSaveFailed(true)
                        } finally {
                          setSaving(false)
                        }
                      }}
                    >
                      <option value="potential">Potential</option>
                      <option value="under_investigation">Under Investigation</option>
                      <option value="confirmed">Confirmed</option>
                      <option value="false_positive">False Positive</option>
                      <option value="not_reproducible">Not Reproducible</option>
                      <option value="accepted_risk">Accepted Risk</option>
                    </select>
                  </div>
                </div>
              )}
            </div>
          ))}
        </div>
      )}
      {!loading && !failed && total > pageSize && (
        <nav aria-label="Finding pages" className="flex items-center gap-3">
          <button className="btn-secondary" disabled={!page} onClick={() => navigatePage(page - 1)}>Previous</button>
          Page {page + 1} of {Math.ceil(total / pageSize)}
          <button className="btn-secondary" disabled={(page + 1) * pageSize >= total} onClick={() => navigatePage(page + 1)}>Next</button>
        </nav>
      )}
    </div>
  )
}

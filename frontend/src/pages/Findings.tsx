import { useEffect, useState } from 'react'
import { useSearchParams, Link } from 'react-router-dom'
import { Search, Bug, ChevronDown, ChevronRight, Plus } from 'lucide-react'
import { findingService } from '../services/findingService'
import type { Finding, Severity, ValidationStatus } from '../types'
import SeverityBadge from '../components/common/SeverityBadge'
import StatusBadge from '../components/common/StatusBadge'
import LoadingSpinner from '../components/common/LoadingSpinner'
import EmptyState from '../components/common/EmptyState'

export default function Findings() {
  const [searchParams] = useSearchParams()
  const assessmentFilter = searchParams.get('assessment_id') ?? undefined

  const [findings, setFindings] = useState<Finding[]>([])
  const [loading, setLoading] = useState(true)
  const [search, setSearch] = useState('')
  const [severityFilter, setSeverityFilter] = useState<Severity | ''>('')
  const [statusFilter, setStatusFilter] = useState<ValidationStatus | ''>('')
  const [expanded, setExpanded] = useState<string | null>(null)

  useEffect(() => {
    setLoading(true)
    findingService
      .list({
        assessment_id: assessmentFilter,
        severity: severityFilter || undefined,
        validation_status: statusFilter || undefined,
        limit: 500,
      })
      .then((data) => setFindings(data.items))
      .finally(() => setLoading(false))
  }, [assessmentFilter, severityFilter, statusFilter])

  const filtered = findings.filter((f) => {
    if (!search) return true
    const q = search.toLowerCase()
    return (
      f.title.toLowerCase().includes(q) ||
      (f.affected_endpoint ?? '').toLowerCase().includes(q) ||
      (f.finding_code ?? '').toLowerCase().includes(q)
    )
  })

  return (
    <div className="space-y-5">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-semibold text-white">Findings</h1>
          <p className="text-sm text-gray-500 mt-0.5">{filtered.length} showing</p>
        </div>
        <Link
          to={`/findings/new${assessmentFilter ? `?assessment_id=${assessmentFilter}` : ''}`}
          className="btn-primary flex items-center gap-2 text-sm"
        >
          <Plus size={15} /> Add Manual Finding
        </Link>
      </div>

      {/* Filters */}
      <div className="flex gap-3 flex-wrap">
        <div className="relative flex-1 min-w-48">
          <Search size={15} className="absolute left-3 top-1/2 -translate-y-1/2 text-gray-500" />
          <input
            className="input pl-9 text-sm"
            placeholder="Search findings…"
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
      </div>

      {loading ? (
        <div className="flex justify-center py-16"><LoadingSpinner size={32} /></div>
      ) : filtered.length === 0 ? (
        <EmptyState
          icon={Bug}
          title="No findings"
          description={
            search || severityFilter || statusFilter
              ? 'No findings match the current filters.'
              : 'Run a scan to discover findings, or add manual findings.'
          }
        />
      ) : (
        <div className="space-y-1.5">
          {filtered.map((f) => (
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

                  {/* Evidence from scanner_raw */}
                  <EvidenceSection findingId={f.id} />

                  <div className="flex gap-2 pt-1">
                    <Link to={`/findings/${f.id}`} className="btn-secondary text-xs py-1 px-2">
                      Full Detail
                    </Link>
                    <select
                      className="input text-xs py-1 w-48"
                      defaultValue={f.validation_status}
                      onChange={async (e) => {
                        await findingService.validate(f.id, e.target.value as ValidationStatus)
                        setFindings(prev => prev.map(x =>
                          x.id === f.id ? { ...x, validation_status: e.target.value as ValidationStatus } : x
                        ))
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
    </div>
  )
}

function EvidenceSection({ findingId }: { findingId: string }) {
  const [evidence, setEvidence] = useState<string | null>(null)
  useEffect(() => {
    findingService.get(findingId).then((f) => {
      const raw = (f as any).scanner_raw
      if (raw?.evidence) setEvidence(raw.evidence)
    }).catch(() => {})
  }, [findingId])

  if (!evidence) return null
  return (
    <div>
      <p className="text-gray-500 text-xs mb-0.5">Evidence</p>
      <pre className="bg-surface-900 rounded p-2 text-xs text-gray-400 overflow-x-auto whitespace-pre-wrap font-mono">
        {evidence}
      </pre>
    </div>
  )
}

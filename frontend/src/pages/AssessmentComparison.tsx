import { useState, useEffect } from 'react'
import { Link } from 'react-router-dom'
import { GitCompare, AlertTriangle, CheckCircle, TrendingUp, Minus } from 'lucide-react'
import { api } from '../services/api'
import { assessmentService } from '../services/assessmentService'
import type { Assessment, Severity } from '../types'
import SeverityBadge from '../components/common/SeverityBadge'
import LoadingSpinner from '../components/common/LoadingSpinner'

interface FindingSummary {
  id: string
  finding_code: string
  title: string
  severity: string
  affected_endpoint: string | null
  validation_status: string
}

interface ComparisonResult {
  assessment_a: string
  assessment_b: string
  new: FindingSummary[]
  fixed: FindingSummary[]
  regressed: FindingSummary[]
  unchanged: FindingSummary[]
}

function FindingRow({ f }: { f: FindingSummary }) {
  return (
    <div className="flex items-center justify-between py-2 border-b border-surface-700 last:border-0">
      <div className="flex-1 min-w-0">
        <div className="flex items-center gap-2">
          <span className="font-mono text-xs text-gray-500">{f.finding_code}</span>
          <SeverityBadge severity={f.severity as Severity} />
        </div>
        <Link to={`/findings/${f.id}`} className="text-sm text-gray-200 hover:text-accent truncate block mt-0.5">
          {f.title}
        </Link>
        {f.affected_endpoint && (
          <p className="text-xs text-gray-500 font-mono truncate">{f.affected_endpoint}</p>
        )}
      </div>
    </div>
  )
}

function Section({ title, icon, color, items, emptyText }: {
  title: string
  icon: React.ReactNode
  color: string
  items: FindingSummary[]
  emptyText: string
}) {
  return (
    <div className="card">
      <div className={`flex items-center gap-2 mb-3 ${color}`}>
        {icon}
        <h2 className="font-semibold">{title}</h2>
        <span className="ml-auto text-sm font-mono">{items.length}</span>
      </div>
      {items.length === 0 ? (
        <p className="text-sm text-gray-500">{emptyText}</p>
      ) : (
        <div>
          {items.map(f => <FindingRow key={f.id} f={f} />)}
        </div>
      )}
    </div>
  )
}

export default function AssessmentComparison() {
  const [assessments, setAssessments] = useState<Assessment[]>([])
  const [assessmentA, setAssessmentA] = useState('')
  const [assessmentB, setAssessmentB] = useState('')
  const [result, setResult] = useState<ComparisonResult | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    assessmentService.list({ limit: 200 }).then(d => setAssessments(d.items)).catch(() => {})
  }, [])

  async function compare() {
    if (!assessmentA || !assessmentB) return setError('Select two assessments to compare')
    if (assessmentA === assessmentB) return setError('Select two different assessments')
    setError(null)
    setLoading(true)
    try {
      const data = await api.get<ComparisonResult>(`/assessments/compare?a=${assessmentA}&b=${assessmentB}`)
      setResult(data)
    } catch (err: unknown) {
      const msg = (err && typeof err === 'object' && 'detail' in err && typeof err.detail === 'string')
        ? err.detail
        : 'Comparison failed'
      setError(msg)
    } finally {
      setLoading(false)
    }
  }

  const aLabel = assessments.find(a => a.id === assessmentA)?.name
  const bLabel = assessments.find(a => a.id === assessmentB)?.name

  return (
    <div className="max-w-4xl space-y-5">
      <div className="flex items-center gap-2">
        <GitCompare size={20} className="text-accent" />
        <h1 className="text-xl font-semibold text-white">Assessment Comparison</h1>
      </div>
      <p className="text-sm text-gray-500">
        Compare two assessments to see which findings are new, fixed, or regressed.
      </p>

      <div className="card space-y-4">
        <div className="grid grid-cols-2 gap-4">
          <div>
            <label className="label">Baseline (older)</label>
            <select className="input" value={assessmentA} onChange={e => setAssessmentA(e.target.value)}>
              <option value="">Select assessment A…</option>
              {assessments.map(a => (
                <option key={a.id} value={a.id}>{a.name} ({a.assessment_code})</option>
              ))}
            </select>
          </div>
          <div>
            <label className="label">Target (newer)</label>
            <select className="input" value={assessmentB} onChange={e => setAssessmentB(e.target.value)}>
              <option value="">Select assessment B…</option>
              {assessments.map(a => (
                <option key={a.id} value={a.id}>{a.name} ({a.assessment_code})</option>
              ))}
            </select>
          </div>
        </div>

        {error && (
          <div className="flex items-center gap-2 text-red-300 text-sm">
            <AlertTriangle size={14} /> {error}
          </div>
        )}

        <button
          className="btn-primary"
          onClick={compare}
          disabled={loading || !assessmentA || !assessmentB}
        >
          {loading ? 'Comparing…' : 'Compare'}
        </button>
      </div>

      {loading && (
        <div className="flex justify-center py-8">
          <LoadingSpinner size={32} />
        </div>
      )}

      {result && !loading && (
        <>
          <p className="text-sm text-gray-400">
            Comparing <span className="text-white font-medium">{aLabel}</span> → <span className="text-white font-medium">{bLabel}</span>
          </p>

          <div className="grid grid-cols-2 gap-4">
            <div className="card text-center">
              <p className="text-2xl font-bold text-red-400">{result.new.length}</p>
              <p className="text-xs text-gray-500 mt-0.5">New findings</p>
            </div>
            <div className="card text-center">
              <p className="text-2xl font-bold text-green-400">{result.fixed.length}</p>
              <p className="text-xs text-gray-500 mt-0.5">Fixed</p>
            </div>
            <div className="card text-center">
              <p className="text-2xl font-bold text-orange-400">{result.regressed.length}</p>
              <p className="text-xs text-gray-500 mt-0.5">Regressed</p>
            </div>
            <div className="card text-center">
              <p className="text-2xl font-bold text-gray-400">{result.unchanged.length}</p>
              <p className="text-xs text-gray-500 mt-0.5">Unchanged</p>
            </div>
          </div>

          <Section
            title="New Findings"
            icon={<AlertTriangle size={16} />}
            color="text-red-400"
            items={result.new}
            emptyText="No new findings — nice!"
          />
          <Section
            title="Fixed"
            icon={<CheckCircle size={16} />}
            color="text-green-400"
            items={result.fixed}
            emptyText="No findings were fixed between these assessments."
          />
          <Section
            title="Regressed (severity increased)"
            icon={<TrendingUp size={16} />}
            color="text-orange-400"
            items={result.regressed}
            emptyText="No regressions detected."
          />
          <Section
            title="Unchanged"
            icon={<Minus size={16} />}
            color="text-gray-400"
            items={result.unchanged}
            emptyText="No unchanged findings."
          />
        </>
      )}
    </div>
  )
}

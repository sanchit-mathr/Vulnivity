import { Link, useSearchParams } from 'react-router-dom'
import { useEffect, useState, useCallback, useRef } from 'react'
import {
  FileText,
  Download,
  RefreshCw,
  AlertCircle,
  CheckCircle,
  Loader2,
  ChevronDown,
  ChevronRight,
} from 'lucide-react'
import { apiDate, api, downloadFile } from '../services/api'
import type { Assessment } from '../types'
import LoadingSpinner from '../components/common/LoadingSpinner'
import EmptyState from '../components/common/EmptyState'

// ---- Types ----------------------------------------------------------------

interface Report {
  id: string
  assessment_id: string
  report_code: string
  report_type: string
  report_version: number
  file_path: string | null
  file_hash: string | null
  generated_at: string | null
  generated_by: string | null
  status: 'pending' | 'generating' | 'completed' | 'failed'
  metadata_: Record<string, unknown> | null
  created_at: string
}

interface ReportListResponse {
  items: Report[]
  total: number
}

// ---- Helpers ---------------------------------------------------------------

function statusIcon(status: Report['status']) {
  switch (status) {
    case 'completed':
      return <CheckCircle size={14} className="text-green-400" />
    case 'generating':
    case 'pending':
      return <Loader2 size={14} className="text-blue-400 animate-spin" />
    case 'failed':
      return <AlertCircle size={14} className="text-red-400" />
  }
}

function statusLabel(status: Report['status']): string {
  return { pending: 'Pending', generating: 'Generating…', completed: 'Completed', failed: 'Failed' }[status] ?? status
}

function reportTypeLabel(t: string): string {
  return t === 'executive_summary' ? 'Executive Summary' : 'Full Technical Report'
}

// ---- AssessmentReportCard --------------------------------------------------

function AssessmentReportCard({
  assessment,
  reportRefreshKey,
}: {
  assessment: Assessment
  reportRefreshKey: number
}) {
  const [reports, setReports] = useState<Report[]>([])
  const [generating, setGenerating] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [expanded, setExpanded] = useState(false)
  const pollRef = useRef<ReturnType<typeof setInterval> | null>(null)

  const loadReports = useCallback(async () => {
    try {
      const res = await api.get<ReportListResponse>(
        `/reports?assessment_id=${assessment.id}`,
      )
      setError(null)
      setReports(res.items)
      // Keep polling if any report is still in progress
      const inProgress = res.items.some(
        (r) => r.status === 'generating' || r.status === 'pending',
      )
      if (!inProgress && pollRef.current) {
        clearInterval(pollRef.current)
        pollRef.current = null
      }
    } catch {
      setError('Could not load reports. Refresh to try again.')
    }
  }, [assessment.id])

  useEffect(() => {
    loadReports()
    return () => {
      if (pollRef.current) clearInterval(pollRef.current)
    }
  }, [loadReports, reportRefreshKey])

  async function generate(reportType: string) {
    setGenerating(true)
    setError(null)
    try {
      await api.post(`/assessments/${assessment.id}/reports`, {
        report_type: reportType,
        prepared_by: 'Vulnivity',
      })
      await loadReports()
      // Poll until done
      if (!pollRef.current) {
        pollRef.current = setInterval(loadReports, 3000)
      }
    } catch (err: unknown) {
      const e = err as { detail?: string; message?: string }
      setError(e?.detail ?? e?.message ?? 'Generation failed')
    } finally {
      setGenerating(false)
    }
  }

  async function regenerate(reportId: string) {
    setError(null)
    try {
      await api.post(`/reports/${reportId}/regenerate`, {})
      await loadReports()
      if (!pollRef.current) {
        pollRef.current = setInterval(loadReports, 3000)
      }
    } catch (err: unknown) {
      const e = err as { detail?: string; message?: string }
      setError(e?.detail ?? e?.message ?? 'Regeneration failed')
    }
  }

  const latestFull = reports.find((r) => r.report_type === 'full_technical')
  const latestExec = reports.find((r) => r.report_type === 'executive_summary')

  return (
    <div className="card space-y-4">
      {/* Header */}
      <div className="flex items-start justify-between">
        <div>
          <h3 className="font-medium text-white text-sm">{assessment.name}</h3>
          <p className="text-xs text-gray-500 mt-0.5">
            {assessment.assessment_code} · {assessment.target_url}
          </p>
        </div>
        <button
          className="text-gray-500 hover:text-gray-300 transition-colors"
          onClick={() => setExpanded((e) => !e)}
          aria-label="Toggle previous versions"
        >
          {expanded ? <ChevronDown size={16} /> : <ChevronRight size={16} />}
        </button>
      </div>

      {error && (
        <div className="flex items-center gap-2 text-sm text-red-400 bg-red-900/20 border border-red-700 rounded p-2">
          <AlertCircle size={14} />
          {error}
        </div>
      )}

      {/* Generate buttons */}
      <div className="flex flex-wrap gap-2">
        <button
          className="btn-primary text-xs flex items-center gap-1.5"
          onClick={() => generate('full_technical')}
          disabled={generating}
        >
          {generating ? (
            <Loader2 size={12} className="animate-spin" />
          ) : (
            <FileText size={12} />
          )}
          Generate Full Technical Report
        </button>
        <button
          className="btn-secondary text-xs flex items-center gap-1.5"
          onClick={() => generate('executive_summary')}
          disabled={generating}
        >
          {generating ? (
            <Loader2 size={12} className="animate-spin" />
          ) : (
            <FileText size={12} />
          )}
          Generate Executive Summary
        </button>
      </div>

      {/* Latest reports */}
      {(latestFull || latestExec) && (
        <div className="space-y-2">
          <p className="text-xs text-gray-500 uppercase tracking-wide font-semibold">
            Latest Reports
          </p>
          {[latestFull, latestExec].filter(Boolean).map((r) => (
            <ReportRow key={r!.id} report={r!} onRegenerate={regenerate} />
          ))}
        </div>
      )}

      {/* Previous versions (expanded) */}
      {expanded && reports.length > 0 && (
        <div className="space-y-1 border-t border-surface-600 pt-3">
          <p className="text-xs text-gray-500 uppercase tracking-wide font-semibold">
            All Versions ({reports.length})
          </p>
          {reports.map((r) => (
            <ReportRow key={r.id} report={r} onRegenerate={regenerate} compact />
          ))}
        </div>
      )}

      {reports.length === 0 && (
        <p className="text-xs text-gray-500">No reports generated yet.</p>
      )}
    </div>
  )
}

// ---- ReportRow -------------------------------------------------------------

function ReportRow({
  report,
  onRegenerate,
  compact = false,
}: {
  report: Report
  onRegenerate: (id: string) => void
  compact?: boolean
}) {
  return (
    <div
      className={`flex items-center gap-3 ${compact ? 'py-1 text-xs' : 'py-2 text-sm'} rounded px-2 bg-surface-700`}
    >
      {statusIcon(report.status)}
      <div className="flex-1 min-w-0">
        <span className="text-gray-200 font-medium truncate block">
          {reportTypeLabel(report.report_type)} v{report.report_version}
        </span>
        {!compact && (
          <span className="text-gray-500 text-xs">
            {report.generated_at
              ? `Generated ${apiDate(report.generated_at).toLocaleString()}`
              : `Created ${apiDate(report.created_at).toLocaleString()}`}
            {report.generated_by ? ` by ${report.generated_by}` : ''}
          </span>
        )}
        {report.file_hash && (
          <details className="text-xs text-gray-400">
            <summary className="cursor-pointer">
              PDF {typeof report.metadata_?.size_bytes === 'number' &&
                (report.metadata_.size_bytes / 1024).toFixed(1) + ' KiB'} / SHA-256
            </summary>
            <p className="break-all">{report.file_hash}</p>
          </details>
        )}
      </div>
      <span
        className={`text-xs px-1.5 py-0.5 rounded font-medium ${
          report.status === 'completed'
            ? 'bg-green-900/40 text-green-300'
            : report.status === 'failed'
            ? 'bg-red-900/40 text-red-300'
            : 'bg-blue-900/40 text-blue-300'
        }`}
      >
        {statusLabel(report.status)}
      </span>
      {report.status === 'completed' && (
        <button
          onClick={() => downloadFile(`/reports/${report.id}/download`, `${report.report_type}-${report.id}.pdf`)
            .catch(err => window.alert(err.message))}
          className="btn-primary text-xs flex items-center gap-1 py-1 px-2"
          title="Download PDF"
        >
          <Download size={12} />
          PDF
        </button>
      )}
      {(report.status === 'failed' || report.status === 'completed') && (
        <button
          className="btn-secondary text-xs flex items-center gap-1 py-1 px-2"
          onClick={() => onRegenerate(report.id)}
          title="Regenerate"
        >
          <RefreshCw size={12} />
        </button>
      )}
    </div>
  )
}

// ---- Main page -------------------------------------------------------------

export default function Reports() {
  const [assessments, setAssessments] = useState<Assessment[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [reportRefreshKey, setReportRefreshKey] = useState(0)

  const [params] = useSearchParams()
  const selected = params.get('assessment_id')
  useEffect(() => {
    let active = true
    setLoading(true)
    setError(null)
    async function load() {
      if (selected) return [await api.get<Assessment>('/assessments/' + encodeURIComponent(selected))]
      const rows: Assessment[] = []
      while (active) {
        const page = await api.get<{ items: Assessment[]; total: number }>(
          '/assessments?limit=200&skip=' + rows.length)
        rows.push(...page.items)
        if (!page.items.length || rows.length >= page.total) break
      }
      return rows
    }
    load().then(rows => { if (active) setAssessments(rows) })
      .catch(() => { if (active) setError('Failed to load assessments') })
      .finally(() => { if (active) setLoading(false) })
    return () => { active = false }
  }, [selected])

  if (loading) {
    return (
      <div className="flex justify-center py-16">
        <LoadingSpinner size={32} />
      </div>
    )
  }

  if (error) {
    return (
      <div className="card border-red-700 text-red-300 flex items-center gap-2">
        <AlertCircle size={16} />
        {error}
      </div>
    )
  }

  return (
    <div className="space-y-5">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-semibold text-white">Reports</h1>
        <button
          className="btn-secondary text-sm flex items-center gap-1.5"
          onClick={() => setReportRefreshKey((k) => k + 1)}
        >
          <RefreshCw size={14} />
          Refresh
        </button>
      </div>

      {selected && assessments.length === 1 && (
        <nav className="flex gap-4 text-sm text-accent">
          <Link to={'/assessments/' + assessments[0].id}>Back to assessment</Link>
          <Link to="/reports">All reports</Link>
        </nav>
      )}
      {assessments.length === 0 ? (
        <EmptyState
          icon={FileText}
          title="No assessments yet"
          description="Create an assessment first, then return here to generate PDF reports."
        />
      ) : (
        <div className="space-y-4">
          {assessments.map((a) => (
            <AssessmentReportCard
              key={a.id}
              assessment={a}
              reportRefreshKey={reportRefreshKey}
            />
          ))}
        </div>
      )}
    </div>
  )
}

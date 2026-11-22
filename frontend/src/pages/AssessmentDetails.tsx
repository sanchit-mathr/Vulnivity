import { useEffect, useState, useCallback, useRef } from 'react'
import { useParams, Link } from 'react-router-dom'
import { Play, AlertTriangle, ExternalLink, StopCircle, RefreshCw } from 'lucide-react'
import { assessmentService } from '../services/assessmentService'
import { progressService, ProgressSnapshot } from '../services/progressService'
import { api } from '../services/api'
import type { Assessment } from '../types'
import StatusBadge from '../components/common/StatusBadge'
import LoadingSpinner from '../components/common/LoadingSpinner'

function elapsed(secs: number | null): string {
  if (secs === null) return '—'
  if (secs < 60) return `${Math.round(secs)}s`
  const m = Math.floor(secs / 60)
  const s = Math.round(secs % 60)
  return `${m}m ${s}s`
}

const statusDot: Record<string, string> = {
  completed: 'bg-green-400',
  running:   'bg-blue-400 animate-pulse',
  failed:    'bg-red-400',
  skipped:   'bg-gray-500',
  pending:   'bg-gray-600',
  canceled:  'bg-yellow-400',
}

const severityText: Record<string, string> = {
  debug:    'text-gray-500',
  info:     'text-gray-300',
  warning:  'text-yellow-400',
  error:    'text-red-400',
  critical: 'text-red-500',
}

export default function AssessmentDetails() {
  const { id } = useParams<{ id: string }>()
  const [assessment, setAssessment] = useState<Assessment | null>(null)
  const [progress, setProgress] = useState<ProgressSnapshot | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [actionMsg, setActionMsg] = useState<string | null>(null)
  const [starting, setStarting] = useState(false)
  const [canceling, setCanceling] = useState(false)
  const wsCleanupRef = useRef<(() => void) | null>(null)

  const loadAssessment = useCallback(async () => {
    if (!id) return
    const a = await assessmentService.get(id)
    setAssessment(a)
  }, [id])

  const loadProgress = useCallback(async () => {
    if (!id) return
    try {
      const snap = await progressService.get(id)
      setProgress(snap)
    } catch { /* not running yet — ok */ }
  }, [id])

  // Subscribe to WebSocket while running
  const startWebSocket = useCallback(() => {
    if (!id) return
    wsCleanupRef.current?.()
    const cleanup = progressService.subscribe(
      id,
      (snap) => setProgress(snap),
      () => { loadAssessment(); loadProgress() },
    )
    wsCleanupRef.current = cleanup
  }, [id, loadAssessment, loadProgress])

  useEffect(() => {
    if (!id) return
    Promise.all([loadAssessment(), loadProgress()])
      .catch(() => setError('Failed to load assessment.'))
      .finally(() => setLoading(false))
    return () => wsCleanupRef.current?.()
  }, [id, loadAssessment, loadProgress])

  // Auto-open WS if assessment is already running when we land on the page
  useEffect(() => {
    if (assessment?.status === 'running') startWebSocket()
  }, [assessment?.status, startWebSocket])

  async function startScan() {
    if (!id || !assessment) return
    setStarting(true)
    setActionMsg(null)
    try {
      const result = await assessmentService.startScan(id)
      setActionMsg(`Scan started. Job: ${result.job_id}`)
      await loadAssessment()
      await loadProgress()
      startWebSocket()
    } catch (err: any) {
      setActionMsg(err?.detail ?? err?.message ?? 'Failed to start scan.')
    } finally {
      setStarting(false)
    }
  }

  async function cancelScan() {
    if (!id || !progress) return
    const orchestratorJob = progress.job_details.find(j => j.module === 'orchestrator')
    if (!orchestratorJob) return
    setCanceling(true)
    try {
      await api.post(`/scans/${orchestratorJob.id}/cancel`)
      setActionMsg('Scan cancellation requested.')
      wsCleanupRef.current?.()
      await loadAssessment()
      await loadProgress()
    } catch (err: any) {
      setActionMsg(err?.detail ?? 'Failed to cancel scan.')
    } finally {
      setCanceling(false)
    }
  }

  if (loading) return <div className="flex justify-center py-16"><LoadingSpinner size={32} /></div>
  if (error || !assessment) return <div className="card border-red-700 text-red-300">{error ?? 'Not found'}</div>

  const isRunning = assessment.status === 'running'
  const hasRun = ['running', 'completed', 'failed', 'canceled'].includes(assessment.status)

  return (
    <div className="max-w-3xl space-y-5">
      {/* Header */}
      <div className="flex items-start justify-between">
        <div>
          <div className="flex items-center gap-2 mb-1">
            <h1 className="text-xl font-semibold text-white">{assessment.name}</h1>
            <StatusBadge status={assessment.status} />
          </div>
          <p className="text-sm text-gray-500">
            {assessment.assessment_code} · {assessment.organization}
          </p>
        </div>
        <div className="flex gap-2">
          {assessment.status === 'pending' && (
            <button
              className="btn-primary flex items-center gap-2 text-sm"
              onClick={startScan}
              disabled={starting || !assessment.authorization_confirmed}
              title={!assessment.authorization_confirmed ? 'Authorization must be confirmed first' : ''}
            >
              <Play size={14} />
              {starting ? 'Starting…' : 'Start Scan'}
            </button>
          )}
          {isRunning && (
            <button
              className="btn-danger flex items-center gap-2 text-sm"
              onClick={cancelScan}
              disabled={canceling}
            >
              <StopCircle size={14} />
              {canceling ? 'Canceling…' : 'Cancel Scan'}
            </button>
          )}
          {!isRunning && hasRun && (
            <button
              className="btn-secondary flex items-center gap-2 text-sm"
              onClick={() => { loadAssessment(); loadProgress() }}
            >
              <RefreshCw size={14} />
              Refresh
            </button>
          )}
        </div>
      </div>

      {/* Auth warning */}
      {!assessment.authorization_confirmed && (
        <div className="flex items-center gap-2 p-3 bg-yellow-900/20 border border-yellow-700 rounded-md text-yellow-300 text-sm">
          <AlertTriangle size={16} />
          Authorization not confirmed — scanning is blocked.
        </div>
      )}

      {actionMsg && (
        <div className="p-3 bg-blue-900/20 border border-blue-700 rounded-md text-blue-300 text-sm">
          {actionMsg}
        </div>
      )}

      {/* Live progress panel */}
      {progress && hasRun && (
        <div className="card space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-gray-300 uppercase tracking-wide">
              Scan Progress
            </h2>
            <div className="flex items-center gap-4 text-xs text-gray-500">
              {progress.elapsed_seconds !== null && (
                <span>Elapsed: {elapsed(progress.elapsed_seconds)}</span>
              )}
              {progress.current_phase && (
                <span className="text-blue-400">{progress.current_phase}</span>
              )}
            </div>
          </div>

          {/* Phase progress bar */}
          {(() => {
            const total = progress.jobs.total
            const done = progress.jobs.completed + progress.jobs.skipped
            const pct = total > 0 ? Math.round((done / total) * 100) : 0
            return (
              <div>
                <div className="flex justify-between text-xs text-gray-500 mb-1">
                  <span>{done}/{total} phases</span>
                  <span>{pct}%</span>
                </div>
                <div className="h-1.5 bg-surface-600 rounded-full overflow-hidden">
                  <div
                    className="h-full bg-accent rounded-full transition-all duration-500"
                    style={{ width: `${pct}%` }}
                  />
                </div>
              </div>
            )
          })()}

          {/* Job details */}
          <div className="space-y-1">
            {progress.job_details.map((job) => (
              <div key={job.id} className="flex items-center gap-3 py-1.5 text-sm">
                <span
                  className={`w-2 h-2 rounded-full flex-shrink-0 ${statusDot[job.status] ?? 'bg-gray-600'}`}
                />
                <span className="flex-1 text-gray-300 capitalize">
                  {job.module.replace(/_/g, ' ')}
                </span>
                <span className="text-xs text-gray-500 font-mono">
                  {job.duration_seconds !== null
                    ? elapsed(job.duration_seconds)
                    : job.status === 'running'
                    ? 'running…'
                    : ''}
                </span>
                <StatusBadge status={job.status} />
                {job.error && (
                  <span
                    className="text-xs text-red-400 max-w-[200px] truncate"
                    title={job.error}
                  >
                    {job.error}
                  </span>
                )}
              </div>
            ))}
          </div>

          {/* Activity log */}
          {progress.recent_logs.length > 0 && (
            <div>
              <p className="text-xs text-gray-500 uppercase tracking-wide mb-2">Activity Log</p>
              <div className="bg-surface-900 rounded p-3 space-y-1 max-h-48 overflow-y-auto font-mono text-xs">
                {progress.recent_logs.map((log, i) => (
                  <div key={i} className="flex gap-2">
                    <span className="text-gray-600 flex-shrink-0">
                      {new Date(log.timestamp).toLocaleTimeString()}
                    </span>
                    <span className={severityText[log.severity] ?? 'text-gray-300'}>
                      {log.message}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Overview */}
      <div className="card space-y-3">
        <h2 className="text-sm font-semibold text-gray-300 uppercase tracking-wide">Overview</h2>
        <div className="grid grid-cols-2 gap-3 text-sm">
          <div>
            <p className="text-gray-500">Target URL</p>
            <a
              href={assessment.target_url}
              target="_blank"
              rel="noopener noreferrer"
              className="text-accent hover:underline flex items-center gap-1"
            >
              <span className="truncate max-w-[240px]">{assessment.target_url}</span>
              <ExternalLink size={12} className="flex-shrink-0" />
            </a>
          </div>
          <div>
            <p className="text-gray-500">Environment</p>
            <p className="text-gray-200 capitalize">{assessment.environment}</p>
          </div>
          <div>
            <p className="text-gray-500">Scan Profile</p>
            <p className="text-gray-200 capitalize">{assessment.scan_profile}</p>
          </div>
          <div>
            <p className="text-gray-500">Authorization</p>
            <p className={assessment.authorization_confirmed ? 'text-green-400' : 'text-yellow-400'}>
              {assessment.authorization_confirmed ? 'Confirmed' : 'Not confirmed'}
            </p>
          </div>
          <div>
            <p className="text-gray-500">Created</p>
            <p className="text-gray-200">{new Date(assessment.created_at).toLocaleString()}</p>
          </div>
          <div>
            <p className="text-gray-500">Last Updated</p>
            <p className="text-gray-200">{new Date(assessment.updated_at).toLocaleString()}</p>
          </div>
        </div>
        {assessment.description && (
          <div>
            <p className="text-gray-500 text-sm">Description</p>
            <p className="text-gray-300 text-sm mt-0.5">{assessment.description}</p>
          </div>
        )}
      </div>

      {/* Scope */}
      <div className="card space-y-3">
        <h2 className="text-sm font-semibold text-gray-300 uppercase tracking-wide">
          Authorized Scope
        </h2>
        {assessment.scope_entries.length === 0 ? (
          <p className="text-sm text-gray-500">No scope entries defined.</p>
        ) : (
          <div className="space-y-1">
            {assessment.scope_entries.map((entry) => (
              <div key={entry.id} className="flex items-center gap-2 p-2 bg-surface-700 rounded text-sm">
                <span
                  className={`text-xs px-1.5 py-0.5 rounded ${
                    entry.scope_type === 'exclusion' || !entry.is_allowed
                      ? 'bg-red-900/40 text-red-300'
                      : 'bg-green-900/40 text-green-300'
                  }`}
                >
                  {entry.scope_type}
                </span>
                <span className="font-mono text-xs text-gray-300">{entry.scope_value}</span>
                {entry.description && (
                  <span className="text-gray-500 text-xs ml-auto">{entry.description}</span>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="flex gap-3">
        <Link to="/assessments" className="btn-secondary text-sm">← Back</Link>
        <Link to={`/assessments/${assessment.id}/recon`} className="btn-secondary text-sm">
          Reconnaissance
        </Link>
        <Link to={`/findings?assessment_id=${assessment.id}`} className="btn-secondary text-sm">
          View Findings
        </Link>
      </div>
    </div>
  )
}

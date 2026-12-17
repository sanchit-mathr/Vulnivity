import ActivityHistory from '../components/assessments/ActivityHistory'
import { useEffect, useState, useCallback } from 'react'
import { useParams, Link } from 'react-router-dom'
import { Play, AlertTriangle, ExternalLink, StopCircle, RefreshCw, Pencil, Plus, Trash2 } from 'lucide-react'
import { assessmentService } from '../services/assessmentService'
import { progressService, ProgressSnapshot } from '../services/progressService'
import { apiDate, api } from '../services/api'
import type { Assessment } from '../types'
import StatusBadge from '../components/common/StatusBadge'
import LoadingSpinner from '../components/common/LoadingSpinner'
import EditAssessmentModal from '../components/assessments/EditAssessmentModal'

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

export default function AssessmentDetails() {
  const { id } = useParams<{ id: string }>()
  const [assessment, setAssessment] = useState<Assessment | null>(null)
  const [progress, setProgress] = useState<ProgressSnapshot | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [actionMsg, setActionMsg] = useState<string | null>(null)
  const [starting, setStarting] = useState(false)
  const [canceling, setCanceling] = useState(false)
  const [showEdit, setShowEdit] = useState(false)
  const [connection, setConnection] = useState('History only')

  // Scope management state
  const [scopeType, setScopeType] = useState('hostname')
  const [scopeValue, setScopeValue] = useState('')
  const [scopeAllowed, setScopeAllowed] = useState(true)
  const [addingScope, setAddingScope] = useState(false)
  const [scopeMsg, setScopeMsg] = useState<string | null>(null)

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
    } catch {
      setActionMsg('Activity could not be loaded. Refresh to retry.')
    }
  }, [id])

  useEffect(() => {
    if (!id) return
    let active = true
    setLoading(true)
    setError(null)
    setAssessment(null)
    setProgress(null)
    setConnection('History only')
    assessmentService.get(id).then(item => {
      if (active) setAssessment(item)
    }).catch(() => {
      if (active) setError('Failed to load assessment.')
    }).finally(() => { if (active) setLoading(false) })
    return () => { active = false }
  }, [id])

  useEffect(() => {
    if (!id || assessment?.id !== id) return
    if (!['pending', 'running'].includes(assessment.status)) {
      setConnection('Execution ended')
      void loadProgress()
      return
    }
    let active = true
    let refreshing = false
    const unsubscribe = progressService.subscribe(id, snap => {
      setProgress(snap)
      const changed = apiDate(snap.updated_at).getTime() !== apiDate(assessment.updated_at).getTime()
      if (!refreshing && (changed || snap.status !== assessment.status)) {
        refreshing = true
        assessmentService.get(id).then(item => {
          if (active) setAssessment(item)
        }).catch(() => {
          if (active) setActionMsg('Could not refresh the assessment.')
        }).finally(() => { refreshing = false })
      }
    }, setConnection)
    return () => { active = false; unsubscribe() }
  }, [id, assessment?.id, assessment?.status, assessment?.updated_at, loadProgress])

  async function startScan() {
    if (!id || !assessment) return
    const scope = assessment.scope_entries.map(entry =>
      (entry.is_allowed && entry.scope_type !== 'exclusion' ? 'Include ' : 'Exclude ') +
      entry.scope_type + ' ' + entry.scope_value)
    if (!window.confirm([assessment.name, assessment.target_url, ...scope,
      'Selected profile: ' + assessment.scan_profile,
      assessment.scan_profile === 'passive'
        ? 'Passive profile limits apply (no active probing or port scanning).'
        : 'Active security checks are enabled for this profile within authorized scope.',
      'Confirm authorization and start?'].join('\n'))) return
    setStarting(true)
    setActionMsg(null)
    try {
      const result = await assessmentService.startScan(id)
      setActionMsg(`Scan started. Job: ${result.job_id}`)
      await loadAssessment()
      await loadProgress()
    } catch (err) {
      setActionMsg(err instanceof Error ? err.message : 'Failed to start scan.')
    } finally {
      setStarting(false)
    }
  }

  async function cancelScan() {
    if (!id || !progress) return
    const orchestratorJob = progress.job_details.find(j => j.module === 'orchestrator')
    if (!orchestratorJob) return setActionMsg('No coordinating job was found. Refresh to check status.')
    if (!window.confirm('Request cancellation of this assessment?')) return
    setCanceling(true)
    try {
      await api.post(`/scans/${orchestratorJob.id}/cancel`)
      setActionMsg('Scan cancellation requested.')
      await loadAssessment()
      await loadProgress()
    } catch (err) {
      setActionMsg(err instanceof Error ? err.message : 'Failed to cancel scan.')
    } finally {
      setCanceling(false)
    }
  }

  async function addScope(e: React.FormEvent) {
    e.preventDefault()
    if (!id || !scopeValue.trim()) return
    setAddingScope(true)
    setScopeMsg(null)
    try {
      await assessmentService.addScope(id, {
        scope_type: scopeType,
        scope_value: scopeValue.trim(),
        is_allowed: scopeType !== 'exclusion' && scopeAllowed,
      })
      setScopeValue('')
      setScopeMsg('Scope entry added.')
      await loadAssessment()
    } catch (err) {
      setScopeMsg(err instanceof Error ? err.message : 'Failed to add scope entry.')
    } finally {
      setAddingScope(false)
    }
  }

  async function removeScope(entryId: string) {
    if (!id) return
    setScopeMsg(null)
    try {
      await assessmentService.removeScope(id, entryId)
      setScopeMsg('Scope entry removed.')
      await loadAssessment()
    } catch (err) {
      setScopeMsg(err instanceof Error ? err.message : 'Failed to remove scope entry.')
    }
  }

  if (loading) return <div className="flex justify-center py-16"><LoadingSpinner size={32} /></div>
  if (error || !assessment) return <div className="card border-red-700 text-red-300">{error ?? 'Not found'}</div>

  const isRunning = assessment.status === 'running'
  const hasRun = ['running', 'completed', 'failed', 'canceled'].includes(assessment.status)

  return (
    <div className="max-w-3xl space-y-5">
      {/* Edit modal */}
      {showEdit && (
        <EditAssessmentModal
          assessment={assessment}
          onClose={() => setShowEdit(false)}
          onSaved={(updated) => { setAssessment(updated); setShowEdit(false) }}
        />
      )}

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
          <button
            className="btn-secondary flex items-center gap-2 text-sm"
            disabled={assessment.status !== "pending"}
            onClick={() => setShowEdit(true)}
          >
            <Pencil size={14} />
            Edit
          </button>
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
              disabled={canceling || !progress}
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
          Authorization required. Review the saved scope below.
          {assessment.status === 'pending' && (
            <button className="btn-secondary" onClick={async () => {
              if (!window.confirm('I have reviewed the target, scope and profile and have written authorization.')) return
              try {
                setAssessment(await assessmentService.update(assessment.id, { authorization_confirmed: true }))
              } catch (err) {
                setActionMsg(err instanceof Error ? err.message : 'Authorization failed')
              }
            }}>Confirm authorization</button>
          )}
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

          <div className="text-sm text-gray-300" aria-live="polite">
            {progress.job_details.filter(j => j.module !== 'orchestrator' && j.status === 'completed').length} completed
            {' · '}{progress.job_details.filter(j => j.module !== 'orchestrator' && j.status === 'failed').length} failed
            {' · '}{progress.jobs.skipped} skipped
          </div>

          {/* Job details */}
          <div className="space-y-1">
            {progress.job_details.filter(job => job.module !== 'orchestrator').map((job) => (
              <div key={job.id} className="flex flex-wrap items-center gap-3 py-1.5 text-sm">
                <span
                  className={`w-2 h-2 rounded-full flex-shrink-0 ${statusDot[job.status] ?? 'bg-gray-600'}`}
                />
                <span className="flex-1 text-gray-300 capitalize">
                  {job.module.replace(/_/g, ' ')}
                  {job.tool && <span> / {job.tool}</span>}
                  <span className="block text-xs normal-case text-gray-400">
                    {job.started_at ? apiDate(job.started_at).toLocaleString() : 'No start recorded'}
                    {job.exit_code != null && ' / exit ' + job.exit_code}
                  </span>
                </span>
                <span className="text-xs text-gray-500 font-mono">
                  {job.duration_seconds !== null
                    ? elapsed(job.duration_seconds)
                    : job.status === 'running'
                    ? 'running…'
                    : ''}
                </span>
                <StatusBadge status={job.status} />
                {job.result_summary && <span className="basis-full pl-5 text-xs text-amber-200">
                  {job.result_summary}
                </span>}
                {job.operations?.map((op, index) => (
                  <span key={index} className="basis-full pl-5 text-xs text-gray-300 break-words">
                    {op.tool} · {op.status}
                    {' · exit ' + (op.exit_code ?? 'unknown')}
                    {' · results ' + (op.result_count ?? 'unknown')}
                    {op.error_code && <code> · {op.error_code}</code>}
                    {op.reason && ' — ' + op.reason}
                  </span>
                ))}
                {job.error && (
                  <span className="basis-full pl-5 text-xs text-red-400 break-words">
                    <code className="font-semibold">{job.error_code ?? 'JOB-UNCLASSIFIED'}</code>
                    {' — '}{job.error}
                    {(!job.error_code || job.error_code === 'JOB-UNCLASSIFIED') &&
                      ' No specific error code was recorded for this job.'}
                    <span className="block text-gray-400 select-all">Job {job.id}</span>
                  </span>
                )}
              </div>
            ))}
          </div>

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
            <p className="text-gray-500">Organization</p>
            <p className="text-gray-200 capitalize">{assessment.organization}</p>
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
            <p className="text-gray-200">{apiDate(assessment.created_at).toLocaleString()}</p>
          </div>
          <div>
            <p className="text-gray-500">Started</p>
            {assessment.started_at ? apiDate(assessment.started_at).toLocaleString() : '—'}
          </div>
          <div>
            <p className="text-gray-500">Finished</p>
            {assessment.completed_at ? apiDate(assessment.completed_at).toLocaleString() : '—'}
          </div>
          <div>
            <p className="text-gray-500">Duration</p>
            {assessment.started_at && assessment.completed_at
              ? Math.round((apiDate(assessment.completed_at).getTime() - apiDate(assessment.started_at).getTime()) / 1000) + ' s'
              : '—'}
          </div>
          <div>
            <p className="text-gray-500">Last Updated</p>
            <p className="text-gray-200">{apiDate(assessment.updated_at).toLocaleString()}</p>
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
                  {entry.is_allowed && entry.scope_type !== 'exclusion' ? 'Include' : 'Exclude'} · {entry.scope_type}
                </span>
                <span className="font-mono text-xs text-gray-300 flex-1">{entry.scope_value}</span>
                {entry.description && (
                  <span className="text-gray-500 text-xs">{entry.description}</span>
                )}
                <button
                  className="ml-auto text-gray-600 hover:text-red-400 transition-colors flex-shrink-0"
                  title="Remove scope entry"
                  onClick={() => removeScope(entry.id)}
                  disabled={assessment.status !== 'pending'}
                >
                  <Trash2 size={13} />
                </button>
              </div>
            ))}
          </div>
        )}

        {/* Add scope entry form */}
        {assessment.status === 'pending' && <form onSubmit={addScope} className="flex flex-wrap items-end gap-2 pt-2 border-t border-surface-600">
          <div>
            <label className="block text-xs text-gray-500 mb-1">Type</label>
            <select
              className="input text-sm py-1"
              value={scopeType}
              onChange={(e) => setScopeType(e.target.value)}
            >
              {['domain', 'hostname', 'ip_address', 'cidr', 'url_path', 'exclusion'].map((t) => (
                <option key={t} value={t}>{t}</option>
              ))}
            </select>
          </div>
          <div className="flex-1 min-w-[160px]">
            <label className="block text-xs text-gray-500 mb-1">Value</label>
            <input
              className="input text-sm py-1 w-full"
              placeholder="e.g. example.com"
              value={scopeValue}
              onChange={(e) => setScopeValue(e.target.value)}
              required
            />
          </div>
          <div className="flex items-center gap-1">
            <input
              type="checkbox"
              id="scope-allowed"
              checked={scopeType !== 'exclusion' && scopeAllowed}
              disabled={scopeType === 'exclusion'}
              onChange={(e) => setScopeAllowed(e.target.checked)}
              className="accent-accent"
            />
            <label htmlFor="scope-allowed" className="text-xs text-gray-400">Allowed</label>
          </div>
          <button
            type="submit"
            className="btn-secondary flex items-center gap-1 text-sm py-1"
            disabled={addingScope || !scopeValue.trim() || isRunning}
          >
            <Plus size={13} />
            {addingScope ? 'Adding…' : 'Add'}
          </button>
        </form>}
        {scopeMsg && (
          <p className="text-xs text-blue-400">{scopeMsg}</p>
        )}
      </div>

      <ActivityHistory key={assessment.id} id={assessment.id} connection={connection}
        progress={progress} running={isRunning} />

      <div className="flex flex-wrap gap-3">
        <Link to="/assessments" className="btn-secondary text-sm">← Back</Link>
        <Link to={`/assessments/${assessment.id}/recon`} className="btn-secondary text-sm">
          Reconnaissance
        </Link>
        <Link to={`/findings?assessment_id=${assessment.id}`} className="btn-secondary text-sm">
          View Findings
        </Link>
        <Link to={'/reports?assessment_id=' + assessment.id} className="btn-secondary text-sm">
          View Reports
        </Link>
      </div>
    </div>
  )
}

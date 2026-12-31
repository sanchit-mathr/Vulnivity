import { useEffect, useState } from 'react'
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  Cpu,
  Globe,
  Layers,
  Server,
  ShieldAlert,
  Wifi,
  XCircle,
} from 'lucide-react'
import { apiDate } from '../../../services/api'
import type { JobDetail, ProgressSnapshot } from '../../../services/progressService'
import type { ConsoleTab } from './LiveAssessmentConsole'

function formatDuration(secs: number | null | undefined): string {
  if (secs == null || !Number.isFinite(secs)) return '—'
  if (secs < 60) return `${secs.toFixed(secs < 10 ? 1 : 0)} s`
  const m = Math.floor(secs / 60)
  const s = Math.round(secs % 60)
  return `${m}m ${s}s`
}

function relativeTime(iso: string | null | undefined, nowMs: number): string {
  if (!iso) return 'None yet'
  const diff = Math.max(0, Math.round((nowMs - apiDate(iso).getTime()) / 1000))
  if (diff < 5) return 'just now'
  if (diff < 60) return `${diff}s ago`
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`
  return apiDate(iso).toLocaleTimeString()
}

function jobVisualStatus(job: JobDetail): { label: string; cls: string; icon: React.ElementType } {
  const hasUnverified = (job.operations ?? []).some(
    (op) => op.status === 'returned' && op.completion_verified === false,
  )
  if (job.status === 'running') {
    return { label: 'Running', cls: 'text-blue-300 bg-blue-900/30 border-blue-700/50', icon: Activity }
  }
  if (job.status === 'failed') {
    return { label: 'Failed', cls: 'text-red-300 bg-red-900/30 border-red-700/50', icon: XCircle }
  }
  if (job.status === 'skipped') {
    return { label: 'Skipped', cls: 'text-gray-300 bg-surface-700 border-surface-600', icon: Clock }
  }
  if (job.status === 'completed' && hasUnverified) {
    return {
      label: 'Completed (unverified)',
      cls: 'text-amber-300 bg-amber-900/30 border-amber-700/50',
      icon: AlertTriangle,
    }
  }
  if (job.status === 'completed') {
    return {
      label: 'Completed',
      cls: 'text-emerald-300 bg-emerald-900/30 border-emerald-700/50',
      icon: CheckCircle2,
    }
  }
  return { label: job.status, cls: 'text-gray-300 bg-surface-700 border-surface-600', icon: Clock }
}

const phaseToTarget: Record<string, { tab: ConsoleTab; label: string; sectionId: string }> = {
  reconnaissance: { tab: 'assets_tech', label: 'Jump to Assets ↓', sectionId: 'live-console-assets' },
  technology_detection: {
    tab: 'assets_tech',
    label: 'Jump to Technologies ↓',
    sectionId: 'live-console-technologies',
  },
  endpoint_mapping: { tab: 'endpoints', label: 'Jump to Endpoints ↓', sectionId: 'live-assessment-console' },
  configuration_assessment: { tab: 'findings', label: 'Jump to Findings ↓', sectionId: 'live-assessment-console' },
  vulnerability_assessment: { tab: 'findings', label: 'Jump to Findings ↓', sectionId: 'live-assessment-console' },
}

export default function LiveExecutionOverview({
  progress,
  connection,
  isRunning,
  onSelectTab,
}: {
  progress: ProgressSnapshot
  connection: string
  isRunning: boolean
  onSelectTab: (tab: ConsoleTab, sectionId?: string) => void
}) {
  const [expandedJob, setExpandedJob] = useState<string | null>(null)
  const [nowMs, setNowMs] = useState(Date.now())

  useEffect(() => {
    if (!isRunning) return
    const timer = setInterval(() => setNowMs(Date.now()), 2000)
    return () => clearInterval(timer)
  }, [isRunning])

  const liveness = progress.liveness
  const counts = progress.live_counts
  const phaseJobs = progress.job_details.filter((j) => j.module !== 'orchestrator')

  const heartbeatAge = liveness?.last_heartbeat_at
    ? (nowMs - apiDate(liveness.last_heartbeat_at).getTime()) / 1000
    : null
  const workerAlive = liveness ? liveness.worker_alive : progress.is_live
  const workerState = !isRunning
    ? { label: 'Ended', cls: 'text-gray-300' }
    : !workerAlive
      ? { label: 'Unresponsive', cls: 'text-red-300' }
      : !liveness
        ? { label: 'Alive (legacy backend)', cls: 'text-emerald-300' }
        : heartbeatAge != null && heartbeatAge > 20
          ? { label: 'Heartbeat delayed', cls: 'text-amber-300' }
          : { label: 'Alive', cls: 'text-emerald-300' }

  const connHealthy = connection === 'Connected' || connection === 'Execution ended'
  const progressPct =
    liveness?.progress_mode === 'bounded' &&
    liveness.completed_units != null &&
    liveness.total_units != null &&
    liveness.total_units > 0
      ? Math.min(100, Math.round((liveness.completed_units / liveness.total_units) * 100))
      : null

  return (
    <section className="card space-y-4">
      {/* Independent Health & Liveness Strip */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-surface-700 pb-3">
        <div className="space-y-0.5">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-sm font-semibold text-white uppercase tracking-wide">
              Live Execution Overview
            </h2>
            {progress.current_phase && isRunning && (
              <span className="text-xs px-2 py-0.5 rounded bg-blue-900/40 text-blue-300 border border-blue-700/50">
                {progress.current_phase}
              </span>
            )}
          </div>
          {isRunning && (liveness?.current_step || liveness?.current_tool || liveness?.current_asset) && (
            <p className="text-xs text-gray-400">
              {liveness.current_step ?? 'Executing'}
              {liveness.current_tool && <span className="text-gray-300"> · {liveness.current_tool}</span>}
              {liveness.current_asset && (
                <span className="font-mono text-gray-300"> · {liveness.current_asset}</span>
              )}
            </p>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-3 text-xs">
          <span className="inline-flex items-center gap-1.5 px-2 py-1 rounded bg-surface-900 border border-surface-700">
            <Wifi size={12} className={connHealthy ? 'text-emerald-400' : 'text-amber-400'} />
            <span className="text-gray-400">Stream:</span>
            <span className={connHealthy ? 'text-gray-200' : 'text-amber-300'}>{connection}</span>
          </span>
          <span className="inline-flex items-center gap-1.5 px-2 py-1 rounded bg-surface-900 border border-surface-700">
            <Cpu size={12} className={workerState.cls} />
            <span className="text-gray-400">Worker:</span>
            <span className={workerState.cls}>{workerState.label}</span>
          </span>
          <span className="inline-flex items-center gap-1.5 px-2 py-1 rounded bg-surface-900 border border-surface-700">
            <Clock size={12} className="text-gray-400" />
            <span className="text-gray-400">Elapsed:</span>
            <span className="font-mono text-gray-200">{formatDuration(progress.elapsed_seconds)}</span>
          </span>
        </div>
      </div>

      {/* Honest Liveness Timestamps & Indeterminate/Bounded Progress */}
      <div className="space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-gray-400">
          <div className="flex flex-wrap gap-x-4 gap-y-1">
            <span>Last heartbeat: <span className="text-gray-200">{relativeTime(liveness?.last_heartbeat_at, nowMs)}</span></span>
            <span>Last activity: <span className="text-gray-200">{relativeTime(liveness?.last_activity_at ?? progress.last_activity_at, nowMs)}</span></span>
            <span>Last saved result: <span className="text-gray-200">{relativeTime(liveness?.last_result_at, nowMs)}</span></span>
          </div>
          <span>
            {progressPct !== null
              ? `${liveness?.completed_units}/${liveness?.total_units} ${liveness?.unit_label ?? 'units'} (${progressPct}%)`
              : isRunning
                ? 'Progress indeterminate (waiting on active tool)'
                : `${phaseJobs.filter((j) => j.status === 'completed').length} completed · ${phaseJobs.filter((j) => j.status === 'failed').length} failed · ${phaseJobs.filter((j) => j.status === 'skipped').length} skipped`}
          </span>
        </div>
        {isRunning && (
          <div className="h-1.5 w-full rounded-full bg-surface-700 overflow-hidden" aria-label="Execution progress">
            {progressPct !== null ? (
              <div className="h-full bg-accent transition-all duration-300" style={{ width: `${progressPct}%` }} />
            ) : (
              <div className="h-full w-1/3 bg-blue-500/80 rounded-full animate-pulse" />
            )}
          </div>
        )}
      </div>

      {/* Clickable Live Result KPIs */}
      {counts && (
        <div className="grid grid-cols-2 md:grid-cols-5 gap-2.5">
          <button
            type="button"
            onClick={() => onSelectTab('assets_tech', 'live-console-assets')}
            className="text-left rounded-lg border border-surface-600 bg-surface-900/70 hover:border-accent/60 p-3 transition-colors"
          >
            <div className="flex items-center justify-between text-xs text-gray-400">
              <span>Assets</span>
              <Server size={13} className="text-accent" />
            </div>
            <p className="text-xl font-bold text-white mt-0.5">{counts.assets_total}</p>
            <p className="text-[11px] text-gray-400">
              {counts.assets_in_scope + counts.assets_promoted} in scope · {counts.assets_candidate} candidate
            </p>
          </button>

          <button
            type="button"
            onClick={() => onSelectTab('assets_tech', 'live-console-technologies')}
            className="text-left rounded-lg border border-surface-600 bg-surface-900/70 hover:border-accent/60 p-3 transition-colors"
          >
            <div className="flex items-center justify-between text-xs text-gray-400">
              <span>Technologies</span>
              <Layers size={13} className="text-accent" />
            </div>
            <p className="text-xl font-bold text-white mt-0.5">{counts.technologies_total}</p>
            <p className="text-[11px] text-gray-400">
              {counts.raw_tech_detections != null
                ? `from ${counts.raw_tech_detections} raw detections`
                : 'raw count unavailable'}
            </p>
          </button>

          <button
            type="button"
            onClick={() => onSelectTab('endpoints', 'live-assessment-console')}
            className="text-left rounded-lg border border-surface-600 bg-surface-900/70 hover:border-accent/60 p-3 transition-colors"
          >
            <div className="flex items-center justify-between text-xs text-gray-400">
              <span>Endpoints</span>
              <Globe size={13} className="text-accent" />
            </div>
            <p className="text-xl font-bold text-white mt-0.5">{counts.endpoints_total}</p>
            <p className="text-[11px] text-gray-400">{counts.endpoints_critical_high} critical / high risk</p>
          </button>

          <button
            type="button"
            onClick={() => onSelectTab('findings', 'live-assessment-console')}
            className="text-left rounded-lg border border-surface-600 bg-surface-900/70 hover:border-accent/60 p-3 transition-colors"
          >
            <div className="flex items-center justify-between text-xs text-gray-400">
              <span>Potential Findings</span>
              <ShieldAlert size={13} className={counts.findings_total > 0 ? 'text-amber-400' : 'text-accent'} />
            </div>
            <p className={`text-xl font-bold mt-0.5 ${counts.findings_total > 0 ? 'text-amber-300' : 'text-white'}`}>
              {counts.findings_total}
            </p>
            <p className="text-[11px] text-gray-400">
              {counts.findings_confirmed > 0
                ? `${counts.findings_confirmed} confirmed`
                : 'Confirmed: 0 (pending review)'}
            </p>
          </button>

          <button
            type="button"
            onClick={() => onSelectTab('activity', 'live-assessment-console')}
            className="text-left rounded-lg border border-surface-600 bg-surface-900/70 hover:border-accent/60 p-3 transition-colors"
          >
            <div className="flex items-center justify-between text-xs text-gray-400">
              <span>Coverage Rows</span>
              <CheckCircle2 size={13} className="text-accent" />
            </div>
            <p className="text-xl font-bold text-white mt-0.5">{counts.coverage_total}</p>
            <p className="text-[11px] text-gray-400">
              {counts.coverage_total > 0
                ? `${counts.coverage_findings_detected} matched · ${counts.coverage_not_assessed} not assessed`
                : 'Populated in final phase'}
            </p>
          </button>
        </div>
      )}

      {/* Expandable Phase Timeline */}
      <div className="space-y-1.5 border-t border-surface-700 pt-3">
        <p className="text-xs font-semibold uppercase tracking-wide text-gray-400 mb-2">
          Phase Timeline (click any phase to inspect outcomes)
        </p>
        {phaseJobs.map((job) => {
          const vis = jobVisualStatus(job)
          const Icon = vis.icon
          const isOpen = expandedJob === job.id
          const jumpTarget = phaseToTarget[job.module]
          const hasReconcile =
            Boolean(job.reconciliation?.tech_reconciliation) ||
            Boolean(job.reconciliation?.source_breakdown) ||
            (job.operations?.length ?? 0) > 0 ||
            Boolean(job.error)

          return (
            <div key={job.id} className="rounded-md border border-surface-700 bg-surface-900/50">
              <button
                type="button"
                onClick={() => setExpandedJob(isOpen ? null : job.id)}
                className="w-full flex flex-wrap items-center gap-3 px-3 py-2 text-left text-sm hover:bg-surface-700/40 transition-colors"
              >
                {isOpen ? (
                  <ChevronDown size={14} className="text-gray-400 shrink-0" />
                ) : (
                  <ChevronRight size={14} className="text-gray-400 shrink-0" />
                )}
                <Icon size={14} className={vis.cls.split(' ')[0]} />
                <span className="flex-1 text-gray-200 capitalize font-medium">
                  {job.module.replace(/_/g, ' ')}
                </span>
                <span className="font-mono text-xs text-gray-400">
                  {job.duration_seconds != null
                    ? formatDuration(job.duration_seconds)
                    : job.status === 'running'
                      ? 'live…'
                      : '—'}
                </span>
                <span className={`inline-flex items-center px-2 py-0.5 rounded border text-xs ${vis.cls}`}>
                  {vis.label}
                </span>
              </button>

              {isOpen && (
                <div className="px-8 pb-3 pt-1 text-xs space-y-2 border-t border-surface-700/70">
                  {job.result_summary && <p className="text-amber-200">{job.result_summary}</p>}
                  {job.reconciliation?.tech_reconciliation && (
                    <div className="rounded bg-surface-800 border border-surface-700 p-2 text-gray-300">
                      <span className="font-semibold text-white">Technology reconciliation:</span>{' '}
                      {job.reconciliation.tech_reconciliation.raw_detections} raw →{' '}
                      {job.reconciliation.tech_reconciliation.merged_in_batch} merged in batch →{' '}
                      {job.reconciliation.tech_reconciliation.merged_existing} merged existing →{' '}
                      <span className="text-emerald-300 font-semibold">
                        {job.reconciliation.tech_reconciliation.saved_new} new ({job.reconciliation.tech_reconciliation.total_linked} linked)
                      </span>
                    </div>
                  )}
                  {(job.operations ?? []).map((op, idx) => (
                    <div key={op.operation_id ?? idx} className="rounded bg-surface-800/80 border border-surface-700 p-2 space-y-0.5">
                      <div className="flex flex-wrap items-center gap-2 text-gray-200">
                        <span className="font-semibold">{op.tool}</span>
                        <span className="text-gray-400">· {op.status.replace(/_/g, ' ')}</span>
                        {op.completion_verified ? (
                          <span className="text-emerald-300">· verified</span>
                        ) : op.status === 'returned' ? (
                          <span className="text-amber-300">· completion unverified</span>
                        ) : null}
                        <span className="text-gray-500 ml-auto font-mono">
                          exit {op.exit_code ?? 'n/a'} · {formatDuration(op.duration_seconds)}
                        </span>
                      </div>
                      <p className="text-gray-400">
                        Returned {op.result_count ?? 'n/a'} · Parsed {op.parsed_count ?? 'n/a'} · Accepted{' '}
                        {op.accepted_count ?? 'n/a'} · Saved {op.saved_count ?? 'n/a'}
                        {op.merged_count != null && ` · Merged ${op.merged_count}`}
                      </p>
                      {op.reason && <p className="text-gray-300">{op.reason}</p>}
                      {op.error_code && <code className="text-amber-300">{op.error_code}</code>}
                    </div>
                  ))}
                  {job.error && (
                    <p className="text-red-300">
                      <code className="font-semibold">{job.error_code ?? 'JOB-UNCLASSIFIED'}</code> — {job.error}
                    </p>
                  )}
                  {!hasReconcile && !job.result_summary && (
                    <p className="text-gray-500">No detailed operation breakdown recorded for this phase.</p>
                  )}
                  {jumpTarget && (
                    <button
                      type="button"
                      onClick={() => onSelectTab(jumpTarget.tab, jumpTarget.sectionId)}
                      className="text-accent hover:underline font-medium"
                    >
                      {jumpTarget.label}
                    </button>
                  )}
                </div>
              )}
            </div>
          )
        })}
      </div>
    </section>
  )
}

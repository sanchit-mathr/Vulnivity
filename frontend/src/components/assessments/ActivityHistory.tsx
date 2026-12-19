import { useEffect, useLayoutEffect, useRef, useState } from 'react'
import { api, apiDate } from '../../services/api'
import type { LogEntry, ProgressSnapshot } from '../../services/progressService'

interface Row extends LogEntry {
  phase: string | null
  tool: string | null
  details: { operation_id?: string; parsed_count?: number | null; accepted_count?: number | null; saved_count?: number | null; error_code?: string; duration_seconds?: number; result_count?: number; exit_code?: number; status?: string } | null
}
interface Page { items: Row[]; has_more: boolean }
interface Props {
  id: string
  connection: string
  running: boolean
  progress: ProgressSnapshot | null
}

const tasks: Record<string, string> = {
  scope_validation: 'Checking authorized scope',
  reconnaissance: 'Reviewing host discovery',
  technology_detection: 'Identifying technologies',
  endpoint_mapping: 'Mapping web endpoints',
  configuration_assessment: 'Checking application configuration',
  vulnerability_assessment: 'Reviewing vulnerability checks',
  result_normalization: 'Organizing results',
  validation_review: 'Preparing findings for review',
  assessment_completion: 'Finalizing the assessment',
}
const actions: Record<string, string> = {
  tool_outcome: 'Tool outcome',
  recon_subdomains: 'Subdomain discovery results',
  recon_live_host: 'Host availability check',
  recon_host_unreachable: 'Host unreachable',
  tech_detection_results: 'Technology identification results',
  endpoint_mapping_results: 'Web endpoint totals',
  mapping_warning: 'Web mapping warning',
  config_check_results: 'Configuration check results',
  scope_validated: 'Scope check completed',
  normalization_complete: 'Results organized',
  validation_review_pending: 'Awaiting review',
}
function activityTitle(row: Row) {
  if (row.event_type.startsWith('phase_') && row.phase) {
    return tasks[row.phase] ?? row.phase.replace(/_/g, ' ')
  }
  return actions[row.event_type] ?? row.event_type.replace(/_/g, ' ')
}

const toolActions: Record<string, string> = {
  katana: 'Web crawling', subfinder: 'Subdomain discovery', nmap: 'Network discovery',
  nuclei: 'Template checks', zap: 'ZAP checks', httpx: 'Host checks', testssl: 'TLS checks',
}

export function OperationOutcome({ row }: { row: Row }) {
  const d = row.details
  const tool = row.tool ?? 'Unknown tool'
  const action = toolActions[tool.toLowerCase()] ?? 'Tool activity'
  const status = d?.status ?? 'unknown'
  const counts = [d?.parsed_count, d?.accepted_count, d?.saved_count]
  const finished = status === 'completed' && (d?.exit_code == null || d.exit_code === 0)
  const outcome = finished && d?.parsed_count === 0 ? 'completed with zero parsed results'
    : finished && d?.parsed_count != null && d.parsed_count > 0 && d.accepted_count === 0
      ? 'completed, all parsed results filtered out'
      : status === 'returned' ? 'adapter returned, completion unverified' : status.replace(/_/g, ' ')
  return (
    <div className="mt-1 space-y-1">
      <p>{action} · {tool} · {outcome}</p>
      <p className="text-xs text-gray-400">
        {['Parsed', 'Accepted', 'Saved'].map((label, i) => label + ' ' + (counts[i] ?? 'unknown')).join(' · ')}
        {' · Exit ' + (d?.exit_code ?? 'unknown')}
        {' · Duration ' + (d?.duration_seconds == null ? 'unknown' : d.duration_seconds.toFixed(2) + ' s')}
        {d?.result_count != null && ' · Returned ' + d.result_count}
      </p>
      {d?.operation_id && <code className="select-all text-xs text-gray-400">Operation {d.operation_id}</code>}
      <p>{d?.error_code && <code>{d.error_code} · </code>}{row.message}</p>
    </div>
  )
}

interface FilterOption {
  value: string
  label: string
}

interface MultiSelectProps {
  label: string
  placeholder: string
  pluralNoun: string
  options: FilterOption[]
  selected: string[]
  onToggle: (value: string) => void
  onClear: () => void
}

function MultiSelectFilter({
  label,
  placeholder,
  pluralNoun,
  options,
  selected,
  onToggle,
  onClear,
}: MultiSelectProps) {
  const [open, setOpen] = useState(false)
  const containerRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (!open) return
    function onPointerDown(event: MouseEvent) {
      if (containerRef.current && !containerRef.current.contains(event.target as Node)) {
        setOpen(false)
      }
    }
    function onKeyDown(event: KeyboardEvent) {
      if (event.key === 'Escape') setOpen(false)
    }
    document.addEventListener('mousedown', onPointerDown)
    document.addEventListener('keydown', onKeyDown)
    return () => {
      document.removeEventListener('mousedown', onPointerDown)
      document.removeEventListener('keydown', onKeyDown)
    }
  }, [open])

  const selectedLabels = selected.map(
    val => options.find(opt => opt.value === val)?.label ?? val,
  )
  const buttonText =
    selected.length === 0
      ? placeholder
      : selected.length === 1
        ? selectedLabels[0]
        : `${selected.length} ${pluralNoun}`

  return (
    <div ref={containerRef} className="relative">
      <button
        type="button"
        aria-label={label}
        aria-expanded={open}
        aria-haspopup="listbox"
        className="input w-auto text-sm flex items-center gap-2 text-left"
        onClick={() => setOpen(prev => !prev)}
      >
        <span className={selected.length ? 'text-gray-100' : 'text-gray-300'}>{buttonText}</span>
        <span aria-hidden="true" className="text-xs text-gray-400">▾</span>
      </button>
      {open && (
        <div
          role="listbox"
          aria-label={label}
          aria-multiselectable="true"
          className="absolute left-0 mt-1 z-20 min-w-52 max-h-60 overflow-y-auto rounded-md border border-surface-500 bg-surface-800 p-1.5 shadow-lg space-y-1"
        >
          <div className="flex items-center justify-between px-2 py-1 border-b border-surface-600 text-xs text-gray-400">
            <span>{selected.length ? `${selected.length} selected` : 'Select one or more'}</span>
            {selected.length > 0 && (
              <button
                type="button"
                className="text-accent hover:underline"
                onClick={() => {
                  onClear()
                  setOpen(false)
                }}
              >
                All
              </button>
            )}
          </div>
          {options.length === 0 ? (
            <p className="px-2 py-1.5 text-xs text-gray-500">No options available</p>
          ) : (
            options.map(opt => {
              const checked = selected.includes(opt.value)
              return (
                <label
                  key={opt.value}
                  className="flex items-center gap-2 px-2 py-1 rounded text-sm text-gray-200 hover:bg-surface-700 cursor-pointer select-none"
                >
                  <input
                    type="checkbox"
                    className="rounded border-surface-500 bg-surface-700 text-accent focus:ring-accent"
                    checked={checked}
                    onChange={() => onToggle(opt.value)}
                  />
                  <span className="truncate">{opt.label}</span>
                </label>
              )
            })
          )}
        </div>
      )}
    </div>
  )
}

interface ActivityFilters {
  severity: string[]
  event_type: string[]
  phase: string[]
  tool: string[]
  since: string
  until: string
}

const emptyFilters: ActivityFilters = {
  severity: [],
  event_type: [],
  phase: [],
  tool: [],
  since: '',
  until: '',
}

const severityOptions: FilterOption[] = ['debug', 'info', 'warning', 'error', 'critical'].map(
  level => ({ value: level, label: level }),
)

export default function ActivityHistory({ id, connection, running, progress }: Props) {
  const [page, setPage] = useState<Page | null>(null)
  const [anchors, setAnchors] = useState<string[]>([])
  const [filters, setFilters] = useState<ActivityFilters>(emptyFilters)
  const [revision, setRevision] = useState(0)
  const [error, setError] = useState('')
  const [following, setFollowing] = useState(true)
  const [now, setNow] = useState(Date.now())
  const panel = useRef<HTMLDivElement>(null)
  const before = anchors[anchors.length - 1]
  const last = progress?.last_activity_at
  const quiet = running && last && now - apiDate(last).getTime() > 30000
  const signature = (progress?.recent_logs ?? []).map(item => item.id).join(',')
  const [seen, setSeen] = useState('')
  const liveKey = following && !before ? signature : seen
  const jobs = progress?.job_details ?? []

  useEffect(() => {
    if (!running) return
    const timer = setInterval(() => setNow(Date.now()), 5000)
    return () => clearInterval(timer)
  }, [running])

  useEffect(() => {
    let active = true
    const params = new URLSearchParams({ limit: '20' })
    if (before) params.set('before', before)
    for (const [key, value] of Object.entries(filters)) {
      if (Array.isArray(value)) {
        for (const item of value) {
          if (item) params.append(key, item)
        }
      } else if (value) {
        if (key === 'since' || key === 'until') {
          const date = new Date(value)
          if (!Number.isFinite(date.getTime())) continue
          if (key === 'until') date.setSeconds(59, 999)
          params.set(key, date.toISOString())
        } else params.set(key, value)
      }
    }
    api.get<Page>('/assessments/' + id + '/activity?' + params).then(result => {
      if (!active) return
      setError('')
      setPage(result)
      setSeen(liveKey)
    }).catch(() => {
      if (active) setError('Could not load activity. Refresh to retry.')
    })
    return () => { active = false }
  }, [id, filters, before, revision, liveKey])

  useLayoutEffect(() => {
    const node = panel.current
    if (node && following) node.scrollTop = node.scrollHeight
  }, [page, following])

  function latest() {
    setAnchors([])
    setFollowing(true)
    setRevision(n => n + 1)
  }

  function changeDate(key: 'since' | 'until', value: string) {
    setFilters(old => ({ ...old, [key]: value }))
    setPage(null)
    latest()
  }

  function toggleMulti(key: 'severity' | 'event_type' | 'phase' | 'tool', value: string) {
    setFilters(old => {
      const current = old[key]
      const next = current.includes(value)
        ? current.filter(item => item !== value)
        : [...current, value]
      return { ...old, [key]: next }
    })
    setPage(null)
    latest()
  }

  function clearMulti(key: 'severity' | 'event_type' | 'phase' | 'tool') {
    setFilters(old => ({ ...old, [key]: [] }))
    setPage(null)
    latest()
  }

  function clearAllFilters() {
    if (!hasActiveFilters) return
    setFilters(emptyFilters)
    setPage(null)
    latest()
  }

  const activeFilterCount =
    filters.severity.length +
    filters.event_type.length +
    filters.phase.length +
    filters.tool.length +
    (filters.since ? 1 : 0) +
    (filters.until ? 1 : 0)
  const hasActiveFilters = activeFilterCount > 0

  const phaseValues = [
    ...new Set([
      ...jobs.map(j => j.module).filter((v): v is string => Boolean(v)),
      ...filters.phase,
    ]),
  ]
  const toolValues = [
    ...new Set([
      ...jobs
        .flatMap(j => [j.tool, ...(j.operations ?? []).map(op => op.tool)])
        .filter((v): v is string => Boolean(v)),
      ...filters.tool,
    ]),
  ]

  const rows = [...(page?.items ?? [])].reverse()
  const skipped = rows.filter(row => row.details?.status === 'skipped' || row.event_type.startsWith('phase_skipped_'))
  const warnings = rows.filter(row => ['warning', 'error', 'critical'].includes(row.severity))
  return (
    <section className="card space-y-3">
      <div className="flex flex-wrap items-center gap-3">
        <h2 className="text-sm font-semibold uppercase tracking-wide mr-auto">Activity history</h2>
        <span role="status" className="text-xs text-gray-300">{connection}</span>
        <button className="btn-secondary text-sm" onClick={latest}>
          {before || !following ? 'Return to latest' : 'Refresh history'}
        </button>
      </div>
      <p className="text-xs text-gray-400">
        {running ? 'Running' : 'Not running'} / Last activity {last ? apiDate(last).toLocaleString() : 'unavailable'}
        {quiet && ' / No new events for at least 30 seconds'}
        {(!following || before) && seen !== signature && ' / New activity available'}
      </p>
      {!!(skipped.length || warnings.length) && (
        <div className="rounded border border-amber-700 p-3 text-sm text-amber-200" role="status">
          <p>Current page / Warnings and errors: {warnings.length} / Skipped events: {skipped.length}</p>
          {skipped.map(row => <p key={row.id}>{row.message}</p>)}
        </div>
      )}
      <div className="flex flex-wrap items-center gap-2">
        {(['since', 'until'] as const).map(key => (
          <label key={key} className="text-xs text-gray-400 flex items-center gap-1.5">
            <span>{key === 'since' ? 'From (local)' : 'Through (local)'}</span>
            <input type="datetime-local" className="input w-auto text-sm" value={filters[key]}
              onChange={e => changeDate(key, e.target.value)} />
          </label>
        ))}
        <MultiSelectFilter
          label="Activity level"
          placeholder="All levels"
          pluralNoun="levels"
          options={severityOptions}
          selected={filters.severity}
          onToggle={val => toggleMulti('severity', val)}
          onClear={() => clearMulti('severity')}
        />
        <MultiSelectFilter
          label="Activity phase"
          placeholder="All phases"
          pluralNoun="phases"
          options={phaseValues.map(value => ({ value, label: tasks[value] ?? value }))}
          selected={filters.phase}
          onToggle={val => toggleMulti('phase', val)}
          onClear={() => clearMulti('phase')}
        />
        <MultiSelectFilter
          label="Activity tool"
          placeholder="All tools"
          pluralNoun="tools"
          options={toolValues.map(value => ({ value, label: value }))}
          selected={filters.tool}
          onToggle={val => toggleMulti('tool', val)}
          onClear={() => clearMulti('tool')}
        />
        <button
          type="button"
          className="btn-secondary text-sm"
          disabled={!hasActiveFilters}
          onClick={clearAllFilters}
        >
          {hasActiveFilters ? `Clear filters (${activeFilterCount})` : 'Clear filters'}
        </button>
      </div>
      {filters.event_type.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5 text-xs">
          <span className="text-gray-400">Event filters:</span>
          {filters.event_type.map(evt => (
            <button
              key={evt}
              type="button"
              className="inline-flex items-center gap-1 rounded bg-surface-700 border border-surface-500 px-2 py-0.5 text-accent hover:bg-surface-600"
              onClick={() => toggleMulti('event_type', evt)}
              title={`Remove filter (${evt})`}
            >
              <span>{evt}</span>
              <span aria-hidden="true">×</span>
            </button>
          ))}
        </div>
      )}
      {error && <p role="alert" className="text-red-300">{error}</p>}
      <div ref={panel} role="log" aria-label="Recorded activity" className="max-h-80 overflow-y-auto"
        onScroll={e => {
          const node = e.currentTarget
          if (!before) setFollowing(node.scrollHeight - node.scrollTop - node.clientHeight < 12)
        }}>
        {!page ? !error && <p>Loading activity...</p>
          : !rows.length ? <p className="text-sm text-gray-400">No recorded events for this selection.</p>
          : rows.map(row => (
            <div key={row.id} className="border-t border-surface-600 py-2 text-sm break-words">
              <div className="flex flex-wrap gap-2 text-xs text-gray-400">
                <time>{apiDate(row.timestamp).toLocaleString()}</time>
                <span>{row.severity}</span>
                <button
                  type="button"
                  className={filters.event_type.includes(row.event_type) ? 'text-accent font-semibold underline' : 'text-accent'}
                  title={filters.event_type.includes(row.event_type) ? `Remove filter ${row.event_type}` : `Filter by ${row.event_type}`}
                  onClick={() => toggleMulti('event_type', row.event_type)}
                >
                  {activityTitle(row)}
                </button>
                {row.event_type !== 'tool_outcome' && <>
                {row.tool && <span>{row.tool}</span>}
                {row.details?.status && <span>at event: {row.details.status}</span>}
                {row.details?.error_code && <code>{row.details.error_code}</code>}
                {row.details?.duration_seconds != null && <span>{row.details.duration_seconds.toFixed(2) + ' s'}</span>}
                {row.details?.exit_code != null && <span>{'exit ' + row.details.exit_code}</span>}
                {row.details?.result_count != null && <span>{row.details.result_count + ' results'}</span>}
                </>}
              </div>
              {row.event_type === 'tool_outcome' ? <OperationOutcome row={row} /> :
                (!row.phase || !row.details?.status || !/^phase_(start|complete)_/.test(row.event_type)) &&
                <p className="mt-1">{row.message}</p>}
              {row.event_type === 'endpoint_mapping_results' && row.message.includes('Katana crawler') &&
                <p className="text-xs text-amber-200">Legacy summary. Listed sources do not confirm execution.</p>}
            </div>
          ))}
      </div>
      {(before || page?.has_more) && <div className="flex gap-2">
        <button className="btn-secondary" disabled={!page?.has_more} onClick={() => {
          setAnchors(old => [...old, rows[0].id])
          setPage(null)
        }}>Older</button>
        <button className="btn-secondary" disabled={!before} onClick={() => {
          setAnchors(old => old.slice(0, -1))
          setPage(null)
        }}>Newer</button>
      </div>}
    </section>
  )
}

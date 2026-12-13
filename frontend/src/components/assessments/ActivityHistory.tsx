import { useEffect, useLayoutEffect, useRef, useState } from 'react'
import { api, apiDate } from '../../services/api'
import type { LogEntry, ProgressSnapshot } from '../../services/progressService'

interface Row extends LogEntry {
  phase: string | null
  tool: string | null
  details: { duration_seconds?: number; result_count?: number; exit_code?: number; status?: string } | null
}
interface Page { items: Row[]; has_more: boolean }
interface Props {
  id: string
  connection: string
  running: boolean
  progress: ProgressSnapshot | null
}

export default function ActivityHistory({ id, connection, running, progress }: Props) {
  const [page, setPage] = useState<Page | null>(null)
  const [anchors, setAnchors] = useState<string[]>([])
  const [filters, setFilters] = useState({ severity: '', event_type: '', phase: '', tool: '' })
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
    for (const [key, value] of Object.entries(filters)) if (value) params.set(key, value)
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

  function change(key: keyof typeof filters, value: string) {
    setFilters(old => ({ ...old, [key]: value }))
    setPage(null)
    latest()
  }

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
      <div className="flex flex-wrap gap-2">
        <select className="input w-auto text-sm" aria-label="Activity level" value={filters.severity}
          onChange={e => change('severity', e.target.value)}>
          <option value="">All levels</option>
          {['debug', 'info', 'warning', 'error', 'critical'].map(item =>
            <option key={item} value={item}>{item}</option>)}
        </select>
        {(['phase', 'tool'] as const).map(key => (
          <select key={key} aria-label={'Activity ' + key} className="input w-auto text-sm"
            value={filters[key]} onChange={e => change(key, e.target.value)}>
            <option value="">{key === 'phase' ? 'All phases' : 'All tools'}</option>
            {[...new Set(jobs.map(j => key === 'phase' ? j.module : j.tool))].map(value =>
              value && <option key={value} value={value}>{value}</option>)}
          </select>
        ))}
        {filters.event_type && <button className="text-sm text-accent" onClick={() => change('event_type', '')}>
          Clear filter ({filters.event_type})
        </button>}
      </div>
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
                <button className="text-accent" title="Filter by event type"
                  onClick={() => change('event_type', row.event_type)}>{row.event_type}</button>
                {row.phase && <span>{row.phase.replace(/_/g, ' ')}</span>}
                {row.tool && <span>{row.tool}</span>}
                {row.details?.status && <span>{row.details.status}</span>}
                {row.details?.duration_seconds != null && <span>{row.details.duration_seconds.toFixed(2) + ' s'}</span>}
                {row.details?.exit_code != null && <span>{'exit ' + row.details.exit_code}</span>}
                {row.details?.result_count != null && <span>{row.details.result_count + ' results'}</span>}
              </div>
              <p className="mt-1">{row.message}</p>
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

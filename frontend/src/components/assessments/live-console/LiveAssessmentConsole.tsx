import { Fragment, useCallback, useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  Activity,
  ChevronDown,
  ChevronRight,
  Code,
  ExternalLink,
  Globe,
  Maximize2,
  Minimize2,
  Pause,
  Play,
  Server,
  ShieldAlert,
  Terminal,
  X,
} from 'lucide-react'
import { api, apiDate } from '../../../services/api'
import { findingService } from '../../../services/findingService'
import {
  reconService,
  type Asset,
  type DiscoveredEndpoint,
  type Technology,
} from '../../../services/reconService'
import type { ProgressSnapshot } from '../../../services/progressService'
import type { Finding } from '../../../types'
import ActivityHistory from '../ActivityHistory'
import SeverityBadge from '../../common/SeverityBadge'
import { PriorityBadge, PriorityBreakdown } from '../../attack-surface/PriorityBreakdown'

export type ConsoleTab = 'activity' | 'assets_tech' | 'endpoints' | 'findings' | 'diagnostics'

interface ActivityItem {
  id: string
  assessment_id: string
  job_id: string | null
  event_type: string
  message: string
  severity: string
  timestamp: string
  phase: string | null
  tool: string | null
  details: {
    operation_id?: string
    asset_id?: string
    record_type?: string
    parsed_count?: number | null
    accepted_count?: number | null
    saved_count?: number | null
    merged_count?: number | null
    result_count?: number | null
    exit_code?: number | null
    duration_seconds?: number | null
    error_code?: string | null
    status?: string | null
    counts?: Record<string, number>
  } | null
}

const sevDot: Record<string, string> = {
  critical: 'bg-red-500',
  error: 'bg-red-400',
  warning: 'bg-amber-400',
  info: 'bg-emerald-400',
  debug: 'bg-gray-500',
}

export default function LiveAssessmentConsole({
  id,
  activeTab,
  onTabChange,
  progress,
  connection,
  isRunning,
}: {
  id: string
  activeTab: ConsoleTab
  onTabChange: (tab: ConsoleTab) => void
  progress: ProgressSnapshot | null
  connection: string
  isRunning: boolean
}) {
  const [expanded, setExpanded] = useState(false)
  const [paused, setPaused] = useState(false)
  const [groupBy, setGroupBy] = useState<'none' | 'phase' | 'tool' | 'asset'>('none')
  const [activitySearch, setActivitySearch] = useState('')
  const [activityAssetFilter, setActivityAssetFilter] = useState('')
  const [showTechDetailsId, setShowTechDetailsId] = useState<string | null>(null)
  const [showFilters, setShowFilters] = useState(false)

  const [activityItems, setActivityItems] = useState<ActivityItem[]>([])
  const [assets, setAssets] = useState<Asset[]>([])
  const [technologies, setTechnologies] = useState<Technology[]>([])
  const [endpoints, setEndpoints] = useState<DiscoveredEndpoint[]>([])
  const [findings, setFindings] = useState<Finding[]>([])
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null)
  const [expandedTech, setExpandedTech] = useState<string | null>(null)
  const [expandedEp, setExpandedEp] = useState<string | null>(null)

  // Results filters
  const [epSearch, setEpSearch] = useState('')
  const [epMethod, setEpMethod] = useState('')
  const [epAsset, setEpAsset] = useState('')
  const [epSource, setEpSource] = useState('')
  const [findingSev, setFindingSev] = useState('')
  const [findingSearch, setFindingSearch] = useState('')
  const [fallbackCounts, setFallbackCounts] = useState<{
    assets_total: number
    technologies_total: number
    endpoints_total: number
    findings_total: number
  } | null>(null)

  const refreshFallbackCounts = useCallback(async () => {
    try {
      const [summary, fRes] = await Promise.all([
        reconService.summary(id),
        findingService.list({ assessment_id: id, limit: 1 }),
      ])
      setFallbackCounts({
        assets_total: summary.assets_total,
        technologies_total: summary.technologies_total,
        endpoints_total: summary.endpoints_total,
        findings_total: fRes.total,
      })
    } catch {
      // Leave null so UI shows "—" instead of falsely displaying 0
    }
  }, [id])

  const hasServerLiveCounts = Boolean(progress?.live_counts)
  const dataVersion = [
    progress?.last_activity_at ?? '',
    progress?.live_counts?.assets_total ?? '',
    progress?.live_counts?.technologies_total ?? '',
    progress?.live_counts?.endpoints_total ?? '',
    progress?.live_counts?.findings_total ?? '',
    progress?.status ?? '',
  ].join('|')

  useEffect(() => {
    if (hasServerLiveCounts) return
    void refreshFallbackCounts()
    if (!isRunning) return
    const timer = setInterval(() => void refreshFallbackCounts(), 5000)
    return () => clearInterval(timer)
  }, [hasServerLiveCounts, isRunning, refreshFallbackCounts, progress?.last_activity_at])

  const refreshLiveData = useCallback(async () => {
    if (activeTab === 'diagnostics') return
    try {
      if (activeTab === 'activity') {
        const sp = new URLSearchParams({ limit: '100', view: 'analyst' })
        if (activitySearch.trim()) sp.set('search', activitySearch.trim())
        if (activityAssetFilter) sp.set('asset_id', activityAssetFilter)
        const [actRes, assetRes] = await Promise.all([
          api.get<{ items: ActivityItem[] }>(`/assessments/${id}/activity?${sp}`),
          reconService.assets(id, 0, 200),
        ])
        setActivityItems(actRes.items)
        setAssets(assetRes)
      } else if (activeTab === 'assets_tech') {
        const [assetRes, techRes] = await Promise.all([
          reconService.assets(id, 0, 200),
          reconService.technologies(id, 0, 200),
        ])
        setAssets(assetRes)
        setTechnologies(techRes)
      } else if (activeTab === 'endpoints') {
        const [epRes, assetRes] = await Promise.all([
          reconService.endpoints(id, 0, 200, {
            method: epMethod || undefined,
            asset_id: epAsset || undefined,
            discovery_source: epSource || undefined,
            search: epSearch || undefined,
            sort: 'priority_desc',
          }),
          reconService.assets(id, 0, 200),
        ])
        setEndpoints(epRes)
        setAssets(assetRes)
      } else if (activeTab === 'findings') {
        const fRes = await findingService.list({
          assessment_id: id,
          severity: (findingSev || undefined) as Finding['severity'] | undefined,
          search: findingSearch || undefined,
          limit: 200,
        })
        setFindings(fRes.items)
      }
    } catch {
      // Keep prior rows visible if a single live refresh fails transiently
    }
  }, [
    id,
    activeTab,
    activitySearch,
    activityAssetFilter,
    epMethod,
    epAsset,
    epSource,
    epSearch,
    findingSev,
    findingSearch,
  ])

  useEffect(() => {
    if (paused && activeTab === 'activity') return
    void refreshLiveData()
  }, [refreshLiveData, dataVersion, paused, activeTab])

  useEffect(() => {
    if (!isRunning || hasServerLiveCounts || (paused && activeTab === 'activity')) return
    const timer = setInterval(() => void refreshLiveData(), 5000)
    return () => clearInterval(timer)
  }, [isRunning, hasServerLiveCounts, paused, activeTab, refreshLiveData])

  const assetLabelById = useMemo(() => {
    const map = new Map<string, string>()
    for (const a of assets) map.set(a.id, a.asset_value)
    return map
  }, [assets])

  const groupedActivity = useMemo(() => {
    if (groupBy === 'none') return [['All events', activityItems] as [string, ActivityItem[]]]
    const groups = new Map<string, ActivityItem[]>()
    for (const item of activityItems) {
      const key =
        groupBy === 'phase'
          ? (item.phase ?? 'general').replace(/_/g, ' ')
          : groupBy === 'tool'
            ? item.tool ?? 'orchestrator'
            : item.details?.asset_id
              ? assetLabelById.get(item.details.asset_id) ?? item.details.asset_id
              : 'Assessment-wide'
      const arr = groups.get(key) ?? []
      arr.push(item)
      groups.set(key, arr)
    }
    return Array.from(groups.entries())
  }, [activityItems, groupBy, assetLabelById])

  const counts = progress?.live_counts
  const techRec = counts?.tech_reconciliation
  const epBreakdown = counts?.endpoint_source_breakdown

  const assetsBadge = counts?.assets_total ?? fallbackCounts?.assets_total ?? '—'
  const techBadge = counts?.technologies_total ?? fallbackCounts?.technologies_total ?? '—'
  const endpointsBadge = counts?.endpoints_total ?? fallbackCounts?.endpoints_total ?? '—'
  const findingsBadge = counts?.findings_total ?? fallbackCounts?.findings_total ?? '—'

  const tabs: { key: ConsoleTab; label: string; icon: React.ElementType }[] = [
    { key: 'activity', label: 'Live Activity', icon: Activity },
    {
      key: 'assets_tech',
      label: `Assets & Tech (${assetsBadge}/${techBadge})`,
      icon: Code,
    },
    { key: 'endpoints', label: `Endpoints (${endpointsBadge})`, icon: Globe },
    { key: 'findings', label: `Findings (${findingsBadge})`, icon: ShieldAlert },
    { key: 'diagnostics', label: 'Diagnostic Logs', icon: Terminal },
  ]

  const wrapperCls = expanded
    ? 'fixed inset-3 z-50 bg-surface-900 border border-surface-600 rounded-lg p-5 overflow-y-auto shadow-2xl space-y-4'
    : 'card space-y-4'

  return (
    <section id="live-assessment-console" className={wrapperCls}>
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-surface-600 pb-2">
        <nav className="flex flex-wrap gap-1" aria-label="Live assessment console tabs">
          {tabs.map((tab) => {
            const Icon = tab.icon
            const active = activeTab === tab.key
            return (
              <button
                key={tab.key}
                type="button"
                onClick={() => onTabChange(tab.key)}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium transition-colors ${
                  active
                    ? 'bg-accent/15 text-accent border border-accent/40'
                    : 'text-gray-400 hover:text-gray-200 hover:bg-surface-700/60 border border-transparent'
                }`}
              >
                <Icon size={13} />
                {tab.label}
              </button>
            )
          })}
        </nav>

        <div className="flex items-center gap-2">
          {activeTab === 'activity' && isRunning && (
            <button
              type="button"
              onClick={() => setPaused((p) => !p)}
              className="btn-secondary text-xs py-1 px-2.5 inline-flex items-center gap-1"
              title="Pause auto-updating the feed without pausing the assessment"
            >
              {paused ? <Play size={12} /> : <Pause size={12} />}
              {paused ? 'Resume feed' : 'Pause feed'}
            </button>
          )}
          <button
            type="button"
            onClick={() => setExpanded((e) => !e)}
            className="btn-secondary text-xs py-1 px-2 inline-flex items-center gap-1"
            aria-label={expanded ? 'Exit full screen' : 'Expand console'}
          >
            {expanded ? <Minimize2 size={13} /> : <Maximize2 size={13} />}
            {expanded ? 'Collapse' : 'Expand'}
          </button>
        </div>
      </div>

      {/* TAB 1: Live Activity (Analyst View) */}
      {activeTab === 'activity' && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <input
              type="search"
              value={activitySearch}
              onChange={(e) => setActivitySearch(e.target.value)}
              placeholder="Search activity..."
              className="input text-xs py-1.5 w-56"
            />
            <button type="button" onClick={() => setShowFilters((s) => !s)} className="btn-secondary text-xs py-1">
              {showFilters ? 'Hide filters' : 'Filters & grouping'}
            </button>
            {paused && <span className="text-amber-300">Feed paused (scan continues running)</span>}
          </div>

          {showFilters && (
            <div className="flex flex-wrap items-center gap-2 rounded bg-surface-900 border border-surface-700 p-2.5 text-xs">
              <select value={groupBy} onChange={(e) => setGroupBy(e.target.value as 'none' | 'phase' | 'tool' | 'asset')} className="input text-xs py-1">
                <option value="none">Group by: None</option>
                <option value="phase">Group by: Phase</option>
                <option value="tool">Group by: Tool</option>
                <option value="asset">Group by: Asset</option>
              </select>
              <select value={activityAssetFilter} onChange={(e) => setActivityAssetFilter(e.target.value)} className="input text-xs py-1 max-w-xs">
                <option value="">All assets</option>
                {assets.map((a) => (
                  <option key={a.id} value={a.id}>{a.asset_value}</option>
                ))}
              </select>
            </div>
          )}

          <div className={expanded ? 'max-h-[calc(100vh-220px)] overflow-y-auto space-y-3' : 'max-h-[460px] overflow-y-auto space-y-3'}>
            {activityItems.length === 0 ? (
              <p className="text-sm text-gray-400 py-6 text-center">No analyst activity recorded yet.</p>
            ) : (
              groupedActivity.map(([groupTitle, items]) => (
                <div key={groupTitle} className="space-y-1.5">
                  {groupBy !== 'none' && (
                    <h3 className="text-xs font-semibold uppercase tracking-wide text-gray-400 pt-1">
                      {groupTitle} ({items.length})
                    </h3>
                  )}
                  {items.map((item) => {
                    const isOpen = showTechDetailsId === item.id
                    const dot = sevDot[item.severity] ?? sevDot.info
                    const recType = item.details?.record_type
                    const jumpTab: ConsoleTab | null =
                      recType === 'technology'
                        ? 'assets_tech'
                        : recType === 'endpoint'
                          ? 'endpoints'
                          : recType === 'finding'
                            ? 'findings'
                            : null
                    return (
                      <div key={item.id} className="rounded-md border border-surface-700 bg-surface-900/60 px-3 py-2 text-sm space-y-1">
                        <div className="flex flex-wrap items-start gap-2.5">
                          <span className={`w-2 h-2 rounded-full mt-1.5 shrink-0 ${dot}`} />
                          <div className="flex-1 min-w-0 space-y-0.5">
                            <p className="text-gray-100 leading-snug">{item.message}</p>
                            <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[11px] text-gray-400">
                              <time>{apiDate(item.timestamp).toLocaleTimeString()}</time>
                              {item.phase && <span className="capitalize">{item.phase.replace(/_/g, ' ')}</span>}
                              {item.tool && <span className="font-mono text-gray-300">{item.tool}</span>}
                              {item.details?.asset_id && assetLabelById.has(item.details.asset_id) && (
                                <span className="font-mono text-gray-400 truncate max-w-[200px]">
                                  {assetLabelById.get(item.details.asset_id)}
                                </span>
                              )}
                              {jumpTab && (
                                <button type="button" onClick={() => onTabChange(jumpTab)} className="text-accent hover:underline">
                                  View {recType === 'technology' ? 'technologies' : `${recType}s`} →
                                </button>
                              )}
                              {item.details && (
                                <button
                                  type="button"
                                  onClick={() => setShowTechDetailsId(isOpen ? null : item.id)}
                                  className="text-gray-400 hover:text-gray-200 underline decoration-dotted"
                                >
                                  {isOpen ? 'Hide technical details' : 'Technical details'}
                                </button>
                              )}
                            </div>
                          </div>
                        </div>

                        {isOpen && item.details && (
                          <div className="ml-4.5 mt-2 rounded bg-surface-800 border border-surface-700 p-2.5 text-xs font-mono text-gray-300 grid sm:grid-cols-2 gap-1.5">
                            {item.details.operation_id && <div>Op ID: {item.details.operation_id}</div>}
                            {item.details.status && <div>Status: {item.details.status}</div>}
                            {item.details.exit_code != null && <div>Exit code: {item.details.exit_code}</div>}
                            {item.details.duration_seconds != null && (
                              <div>Duration: {item.details.duration_seconds.toFixed(2)} s</div>
                            )}
                            {item.details.error_code && <div className="text-amber-300">Code: {item.details.error_code}</div>}
                            {item.details.result_count != null && <div>Returned: {item.details.result_count}</div>}
                            {item.details.parsed_count != null && <div>Parsed: {item.details.parsed_count}</div>}
                            {item.details.accepted_count != null && <div>Accepted: {item.details.accepted_count}</div>}
                            {item.details.saved_count != null && <div>Saved: {item.details.saved_count}</div>}
                            {item.details.merged_count != null && <div>Merged: {item.details.merged_count}</div>}
                            {item.details.counts && (
                              <div className="sm:col-span-2">
                                Counts: {Object.entries(item.details.counts).map(([k, v]) => `${k}=${v}`).join(' · ')}
                              </div>
                            )}
                          </div>
                        )}
                      </div>
                    )
                  })}
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {/* TAB 2: Assets & Technologies */}
      {activeTab === 'assets_tech' && (
        <div className="space-y-4">
          {techRec && (
            <div className="grid grid-cols-2 sm:grid-cols-5 gap-2 text-xs">
              <div className="rounded bg-surface-900 border border-surface-700 p-2.5">
                <p className="text-gray-400">Assets</p>
                <p className="text-base font-bold text-white">{techRec.assets_fingerprinted}</p>
              </div>
              <div className="rounded bg-surface-900 border border-surface-700 p-2.5">
                <p className="text-gray-400">Raw detections</p>
                <p className="text-base font-bold text-white">{techRec.raw_detections}</p>
              </div>
              <div className="rounded bg-surface-900 border border-surface-700 p-2.5">
                <p className="text-gray-400">Merged in batch</p>
                <p className="text-base font-bold text-amber-300">{techRec.merged_in_batch}</p>
              </div>
              <div className="rounded bg-surface-900 border border-surface-700 p-2.5">
                <p className="text-gray-400">Merged existing</p>
                <p className="text-base font-bold text-amber-300">{techRec.merged_existing}</p>
              </div>
              <div className="rounded bg-surface-900 border border-surface-700 p-2.5">
                <p className="text-gray-400">Linked records</p>
                <p className="text-base font-bold text-emerald-300">{techRec.saved_new} new / {techRec.total_linked}</p>
              </div>
            </div>
          )}

          <div id="live-console-technologies" className="flex items-center justify-between scroll-mt-4">
            <h3 className="text-xs font-semibold uppercase tracking-wide text-gray-400">
              Identified Technologies ({technologies.length})
            </h3>
            <Link to={`/assessments/${id}/recon`} className="text-xs text-accent hover:underline">
              Open Attack Surface Explorer →
            </Link>
          </div>
          {technologies.length === 0 ? (
            <p className="text-sm text-gray-400 py-4">No technologies recorded yet.</p>
          ) : (
            <div className="overflow-x-auto border border-surface-700 rounded-md">
              <table className="w-full text-xs">
                <thead>
                  <tr className="border-b border-surface-600 bg-surface-900 text-left text-gray-400">
                    <th className="px-3 py-2">Technology</th>
                    <th className="px-3 py-2">Version</th>
                    <th className="px-3 py-2">Asset</th>
                    <th className="px-3 py-2">Confidence</th>
                    <th className="px-3 py-2">Source</th>
                    <th className="px-3 py-2 w-8"></th>
                  </tr>
                </thead>
                <tbody>
                  {technologies.map((tech) => (
                    <Fragment key={tech.id}>
                      <tr
                        className="border-b border-surface-700 hover:bg-surface-700/40 cursor-pointer"
                        onClick={() => setExpandedTech(expandedTech === tech.id ? null : tech.id)}
                      >
                        <td className="px-3 py-2 font-medium text-gray-100">{tech.technology_name}</td>
                        <td className="px-3 py-2 font-mono text-gray-300">{tech.version ?? 'Unknown'}</td>
                        <td className="px-3 py-2 font-mono text-gray-300 max-w-[200px] truncate">{tech.asset_value ?? 'Unlinked'}</td>
                        <td className="px-3 py-2 capitalize text-gray-300">{tech.confidence ?? '—'}</td>
                        <td className="px-3 py-2 text-gray-400">{(tech.detection_sources ?? [tech.detection_source]).filter(Boolean).join(', ') || '—'}</td>
                        <td className="px-3 py-2 text-gray-500">{expandedTech === tech.id ? <ChevronDown size={13} /> : <ChevronRight size={13} />}</td>
                      </tr>
                      {expandedTech === tech.id && (
                        <tr className="bg-surface-900 border-b border-surface-700">
                          <td colSpan={6} className="px-5 py-2.5 text-gray-300 space-y-1">
                            <div>Category: <span className="text-gray-100">{tech.category ?? 'Unknown'}</span></div>
                            <div>Detected: {apiDate(tech.detected_at).toLocaleString()}</div>
                            <div>Evidence: <span className="text-gray-400">{tech.evidence ?? 'Withheld'}</span></div>
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <h3 id="live-console-assets" className="text-xs font-semibold uppercase tracking-wide text-gray-400 pt-2 scroll-mt-4">
            Assets ({assets.length})
          </h3>
          <div className="overflow-x-auto border border-surface-700 rounded-md">
            <table className="w-full text-xs">
              <thead>
                <tr className="border-b border-surface-600 bg-surface-900 text-left text-gray-400">
                  <th className="px-3 py-2">Asset</th>
                  <th className="px-3 py-2">Type</th>
                  <th className="px-3 py-2">Scope</th>
                  <th className="px-3 py-2">Scan</th>
                  <th className="px-3 py-2">DNS</th>
                </tr>
              </thead>
              <tbody>
                {assets.slice(0, 50).map((a) => (
                  <tr key={a.id} className="border-b border-surface-700">
                    <td className="px-3 py-2 font-mono text-gray-100 flex items-center gap-1.5">
                      <Server size={12} className="text-gray-400 shrink-0" />
                      {a.asset_value}
                    </td>
                    <td className="px-3 py-2 text-gray-400">{a.asset_type.replace(/_/g, ' ')}</td>
                    <td className="px-3 py-2 text-gray-300">{a.scope_status.replace(/_/g, ' ')}</td>
                    <td className="px-3 py-2 text-gray-400">{a.scan_status.replace(/_/g, ' ')}</td>
                    <td className="px-3 py-2 font-mono text-gray-400">{a.resolved_ips?.join(', ') || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 3: Endpoints */}
      {activeTab === 'endpoints' && (
        <div className="space-y-3">
          {epBreakdown && (
            <div className="overflow-x-auto border border-surface-700 rounded-md">
              <table className="w-full text-xs">
                <thead>
                  <tr className="border-b border-surface-600 bg-surface-900 text-left text-gray-400">
                    <th className="px-3 py-2">Source</th>
                    <th className="px-3 py-2">Returned</th>
                    <th className="px-3 py-2">Accepted</th>
                    <th className="px-3 py-2">Saved</th>
                    <th className="px-3 py-2">Merged</th>
                  </tr>
                </thead>
                <tbody>
                  {Object.entries(epBreakdown).map(([src, row]) => (
                    <tr key={src} className="border-b border-surface-700">
                      <td className="px-3 py-1.5 font-medium text-gray-200 capitalize">{src.replace(/_/g, ' ')}</td>
                      <td className="px-3 py-1.5 font-mono text-gray-300">{row.returned}</td>
                      <td className="px-3 py-1.5 font-mono text-gray-300">{row.accepted}</td>
                      <td className="px-3 py-1.5 font-mono text-emerald-300">{row.saved}</td>
                      <td className="px-3 py-1.5 font-mono text-amber-300">{row.merged}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <div className="flex flex-wrap gap-2 text-xs">
            <input type="search" value={epSearch} onChange={(e) => setEpSearch(e.target.value)} placeholder="Search URL/path..." className="input text-xs py-1.5 w-52" />
            <select value={epAsset} onChange={(e) => setEpAsset(e.target.value)} className="input text-xs py-1.5 max-w-[200px]">
              <option value="">All assets</option>
              {assets.map((a) => <option key={a.id} value={a.id}>{a.asset_value}</option>)}
            </select>
            <select value={epMethod} onChange={(e) => setEpMethod(e.target.value)} className="input text-xs py-1.5">
              <option value="">All methods</option>
              {['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].map((m) => <option key={m} value={m}>{m}</option>)}
            </select>
            <select value={epSource} onChange={(e) => setEpSource(e.target.value)} className="input text-xs py-1.5">
              <option value="">All sources</option>
              {['katana', 'html_link', 'html_form', 'js_api_pattern', 'openapi', 'robots.txt', 'sitemap.xml', 'http_root'].map((s) => (
                <option key={s} value={s}>{s}</option>
              ))}
            </select>
          </div>

          <div className="overflow-x-auto border border-surface-700 rounded-md max-h-[420px] overflow-y-auto">
            <table className="w-full text-xs">
              <thead className="sticky top-0 bg-surface-900">
                <tr className="border-b border-surface-600 text-left text-gray-400">
                  <th className="px-3 py-2">Risk</th>
                  <th className="px-3 py-2">Method</th>
                  <th className="px-3 py-2">URL</th>
                  <th className="px-3 py-2">Status</th>
                  <th className="px-3 py-2">Source</th>
                  <th className="px-3 py-2 w-8"></th>
                </tr>
              </thead>
              <tbody>
                {endpoints.length === 0 ? (
                  <tr><td colSpan={6} className="px-3 py-6 text-center text-gray-400">No endpoints recorded yet.</td></tr>
                ) : (
                  endpoints.map((ep) => (
                    <Fragment key={ep.id}>
                      <tr className="border-b border-surface-700 hover:bg-surface-700/40 cursor-pointer" onClick={() => setExpandedEp(expandedEp === ep.id ? null : ep.id)}>
                        <td className="px-3 py-2"><PriorityBadge score={ep.priority_score} tier={ep.priority_tier} /></td>
                        <td className="px-3 py-2 font-mono font-bold text-gray-200">{ep.http_method}</td>
                        <td className="px-3 py-2 font-mono text-gray-200 max-w-sm truncate">{ep.url}</td>
                        <td className="px-3 py-2 text-gray-400">{ep.status_code ?? '—'}</td>
                        <td className="px-3 py-2 text-gray-400">{(ep.discovery_sources ?? [ep.discovery_source]).filter(Boolean).join(', ')}</td>
                        <td className="px-3 py-2 text-gray-500">{expandedEp === ep.id ? <ChevronDown size={13} /> : <ChevronRight size={13} />}</td>
                      </tr>
                      {expandedEp === ep.id && (
                        <tr className="bg-surface-900 border-b border-surface-700">
                          <td colSpan={6} className="px-5 py-3 space-y-2">
                            <PriorityBreakdown score={ep.priority_score} tier={ep.priority_tier} reasons={ep.priority_reasons} />
                            <div className="text-gray-400">
                              First seen: {apiDate(ep.discovered_at).toLocaleString()}
                              {ep.last_seen_at && ` · Last seen: ${apiDate(ep.last_seen_at).toLocaleString()}`}
                            </div>
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 4: Live Findings */}
      {activeTab === 'findings' && (
        <div className="grid lg:grid-cols-3 gap-4">
          <div className={selectedFinding ? 'lg:col-span-2 space-y-3' : 'lg:col-span-3 space-y-3'}>
            <div className="flex flex-wrap gap-2 text-xs">
              <input type="search" value={findingSearch} onChange={(e) => setFindingSearch(e.target.value)} placeholder="Search findings..." className="input text-xs py-1.5 w-56" />
              <select value={findingSev} onChange={(e) => setFindingSev(e.target.value)} className="input text-xs py-1.5">
                <option value="">All severities</option>
                {['critical', 'high', 'medium', 'low', 'informational'].map((s) => (
                  <option key={s} value={s}>{s}</option>
                ))}
              </select>
            </div>
            <div className="overflow-x-auto border border-surface-700 rounded-md max-h-[420px] overflow-y-auto">
              <table className="w-full text-xs">
                <thead className="sticky top-0 bg-surface-900">
                  <tr className="border-b border-surface-600 text-left text-gray-400">
                    <th className="px-3 py-2">Finding</th>
                    <th className="px-3 py-2">Severity</th>
                    <th className="px-3 py-2">Endpoint / Asset</th>
                    <th className="px-3 py-2">Validation</th>
                  </tr>
                </thead>
                <tbody>
                  {findings.length === 0 ? (
                    <tr><td colSpan={4} className="px-3 py-6 text-center text-gray-400">No findings persisted yet.</td></tr>
                  ) : (
                    findings.map((f) => (
                      <tr
                        key={f.id}
                        className={`border-b border-surface-700 cursor-pointer hover:bg-surface-700/40 ${selectedFinding?.id === f.id ? 'bg-surface-700/60' : ''}`}
                        onClick={() => setSelectedFinding(f)}
                      >
                        <td className="px-3 py-2 font-medium text-gray-100">{f.title}</td>
                        <td className="px-3 py-2"><SeverityBadge severity={f.severity} /></td>
                        <td className="px-3 py-2 font-mono text-gray-400 max-w-[200px] truncate">{f.affected_endpoint || f.affected_asset || '—'}</td>
                        <td className="px-3 py-2 capitalize text-gray-300">{f.validation_status.replace(/_/g, ' ')}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {selectedFinding && (
            <aside className="rounded-md border border-surface-600 bg-surface-900 p-4 space-y-3 text-xs">
              <div className="flex items-start justify-between gap-2">
                <h3 className="text-sm font-semibold text-white">{selectedFinding.title}</h3>
                <button type="button" onClick={() => setSelectedFinding(null)} className="text-gray-400 hover:text-white" aria-label="Close inspector">
                  <X size={15} />
                </button>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <SeverityBadge severity={selectedFinding.severity} />
                <span className="px-2 py-0.5 rounded bg-surface-700 text-gray-300 capitalize">
                  {selectedFinding.validation_status.replace(/_/g, ' ')}
                </span>
                {selectedFinding.confidence && (
                  <span className="text-gray-400">Confidence: {selectedFinding.confidence}</span>
                )}
              </div>
              {selectedFinding.affected_endpoint && (
                <div><span className="text-gray-500">Endpoint:</span> <span className="font-mono text-gray-200 break-all">{selectedFinding.affected_endpoint}</span></div>
              )}
              {selectedFinding.discovered_by && (
                <div><span className="text-gray-500">Source:</span> {selectedFinding.discovered_by}</div>
              )}
              {selectedFinding.description && (
                <p className="text-gray-300 leading-relaxed">{selectedFinding.description}</p>
              )}
              {selectedFinding.severity_rationale && (
                <div><span className="text-gray-500">Severity rationale:</span> {selectedFinding.severity_rationale}</div>
              )}
              {selectedFinding.cwe_ids && selectedFinding.cwe_ids.length > 0 && (
                <div><span className="text-gray-500">CWE:</span> {selectedFinding.cwe_ids.join(', ')}</div>
              )}
              {selectedFinding.remediation_guidance && (
                <div className="border-t border-surface-700 pt-2">
                  <p className="text-gray-500 mb-0.5">Remediation:</p>
                  <p className="text-gray-300">{selectedFinding.remediation_guidance}</p>
                </div>
              )}
              <Link
                to={`/findings/${selectedFinding.id}`}
                className="inline-flex items-center gap-1 text-accent hover:underline font-medium pt-1"
              >
                Open full finding & evidence <ExternalLink size={12} />
              </Link>
            </aside>
          )}
        </div>
      )}

      {/* TAB 5: Diagnostic Logs (Existing ActivityHistory preserved!) */}
      {activeTab === 'diagnostics' && (
        <ActivityHistory id={id} connection={connection} running={isRunning} progress={progress} />
      )}
    </section>
  )
}

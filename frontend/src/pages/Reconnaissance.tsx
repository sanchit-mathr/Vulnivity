import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useNavigate, useParams, Link } from 'react-router-dom'
import {
  ChevronDown,
  ChevronRight,
  Code,
  GitBranch,
  Globe,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react'
import {
  reconService,
  type Asset,
  type AssetDetailResponse,
  type AttackSurfaceResponse,
  type DiscoveredEndpoint,
  type ReconSummary,
  type ScopeStatus,
  type Technology,
} from '../services/reconService'
import LoadingSpinner from '../components/common/LoadingSpinner'
import EmptyState from '../components/common/EmptyState'
import SurfaceMap from '../components/attack-surface/SurfaceMap'
import PromoteAssetModal from '../components/attack-surface/PromoteAssetModal'
import BulkPromoteModal from '../components/attack-surface/BulkPromoteModal'
import CoverageTab from '../components/attack-surface/CoverageTab'
import { PriorityBadge, PriorityBreakdown } from '../components/attack-surface/PriorityBreakdown'

const methodColors: Record<string, string> = {
  GET: 'bg-blue-900/40 text-blue-300',
  POST: 'bg-green-900/40 text-green-300',
  PUT: 'bg-yellow-900/40 text-yellow-300',
  PATCH: 'bg-orange-900/40 text-orange-300',
  DELETE: 'bg-red-900/40 text-red-300',
  HEAD: 'bg-purple-900/40 text-purple-300',
  OPTIONS: 'bg-gray-700 text-gray-400',
}

const scopeStyles: Record<ScopeStatus, string> = {
  in_scope: 'bg-emerald-900/40 text-emerald-300 border-emerald-700/50',
  promoted: 'bg-cyan-900/40 text-cyan-300 border-cyan-700/50',
  candidate: 'bg-amber-900/40 text-amber-300 border-amber-700/50',
  out_of_scope: 'bg-gray-700 text-gray-300 border-gray-600',
  excluded: 'bg-red-900/40 text-red-300 border-red-700/50',
  rejected: 'bg-surface-700 text-gray-400 border-surface-600',
}

const confidenceDot: Record<string, string> = {
  high: 'bg-green-400',
  medium: 'bg-yellow-400',
  low: 'bg-gray-500',
}

type ExplorerTab = 'map' | 'assets' | 'endpoints' | 'technologies' | 'coverage'

function MethodBadge({ method }: { method: string }) {
  const cls = methodColors[method] ?? 'bg-gray-700 text-gray-300'
  return (
    <span className={`inline-block px-1.5 py-0.5 rounded text-xs font-mono font-bold ${cls}`}>
      {method}
    </span>
  )
}

function ScopeBadge({ status }: { status: ScopeStatus }) {
  const cls = scopeStyles[status] ?? scopeStyles.candidate
  return (
    <span className={`inline-flex items-center gap-1 px-1.5 py-0.5 rounded border text-xs font-medium ${cls}`}>
      {status === 'in_scope' || status === 'promoted' ? <ShieldCheck size={11} /> : <ShieldAlert size={11} />}
      {status.replace(/_/g, ' ')}
    </span>
  )
}

function StatCard({
  label,
  value,
  icon: Icon,
  highlight,
}: {
  label: string
  value: number
  icon: React.ElementType
  highlight?: 'amber' | 'red'
}) {
  const valCls =
    highlight === 'red'
      ? 'text-red-300'
      : highlight === 'amber'
        ? 'text-amber-300'
        : 'text-white'
  return (
    <div className="card flex items-center gap-3 py-3">
      <div className="p-2.5 bg-surface-700 rounded-lg">
        <Icon size={16} className="text-accent" />
      </div>
      <div>
        <p className={`text-xl font-bold ${valCls}`}>{value}</p>
        <p className="text-xs text-gray-400">{label}</p>
      </div>
    </div>
  )
}

export default function Reconnaissance() {
  const { id } = useParams<{ id: string }>()
  return <AttackSurfaceExplorer key={id} id={id!} />
}

const pageSize = 25

function AttackSurfaceExplorer({ id }: { id: string }) {
  const navigate = useNavigate()
  const [page, setPage] = useState(0)
  const [summary, setSummary] = useState<ReconSummary | null>(null)
  const [surface, setSurface] = useState<AttackSurfaceResponse | null>(null)
  const [assets, setAssets] = useState<Asset[]>([])
  const [endpoints, setEndpoints] = useState<DiscoveredEndpoint[]>([])
  const [technologies, setTechnologies] = useState<Technology[]>([])
  const [loading, setLoading] = useState(true)
  const [activeTab, setActiveTab] = useState<ExplorerTab>('map')
  const [expandedEp, setExpandedEp] = useState<string | null>(null)
  const [selectedDetail, setSelectedDetail] = useState<AssetDetailResponse | null>(null)
  const [promoteTarget, setPromoteTarget] = useState<Asset | null>(null)
  const [bulkModalAssets, setBulkModalAssets] = useState<Asset[] | null>(null)
  const [loadingAllCandidates, setLoadingAllCandidates] = useState(false)
  const [notice, setNotice] = useState<string | null>(null)
  const [failed, setFailed] = useState(false)
  const [attempt, retry] = useState(0)

  // Filters
  const [scopeFilter, setScopeFilter] = useState('')
  const [assetTypeFilter, setAssetTypeFilter] = useState('')
  const [searchFilter, setSearchFilter] = useState('')
  const [epAssetFilter, setEpAssetFilter] = useState('')
  const [epTierFilter, setEpTierFilter] = useState('')
  const [epCategoryFilter, setEpCategoryFilter] = useState('')
  const [epMethodFilter, setEpMethodFilter] = useState('')
  const [epHasParams, setEpHasParams] = useState(false)
  const [epSort, setEpSort] = useState<'priority_desc' | 'discovered_at' | 'path'>('priority_desc')
  const [techGroupBy, setTechGroupBy] = useState<'asset' | 'technology'>('technology')
  const [selectedCandidateIds, setSelectedCandidateIds] = useState<Set<string>>(new Set())
  const [knownCandidates, setKnownCandidates] = useState<Map<string, Asset>>(new Map())
  const selectAllRef = useRef<HTMLInputElement | null>(null)

  const loadData = useCallback(async () => {
    setLoading(true)
    setFailed(false)
    setExpandedEp(null)
    const skip = page * pageSize
    try {
      const [stats, mapRes, assetRes, epRes, techRes] = await Promise.all([
        reconService.summary(id),
        activeTab === 'map'
          ? reconService.attackSurface(id, { scope_status: scopeFilter || undefined })
          : Promise.resolve(null),
        activeTab === 'assets' || activeTab === 'coverage'
          ? reconService.assets(
              id,
              activeTab === 'coverage' ? 0 : skip,
              activeTab === 'coverage' ? 200 : pageSize,
              {
                scope_status: activeTab === 'assets' ? scopeFilter || undefined : undefined,
                asset_type: activeTab === 'assets' ? assetTypeFilter || undefined : undefined,
                search: activeTab === 'assets' ? searchFilter || undefined : undefined,
              },
            )
          : Promise.resolve([]),
        activeTab === 'endpoints'
          ? reconService.endpoints(id, skip, pageSize, {
              asset_id: epAssetFilter || undefined,
              priority_tier: epTierFilter || undefined,
              endpoint_category: epCategoryFilter || undefined,
              method: epMethodFilter || undefined,
              has_params: epHasParams ? true : undefined,
              search: searchFilter || undefined,
              sort: epSort,
            })
          : Promise.resolve([]),
        activeTab === 'technologies'
          ? reconService.technologies(id, skip, 200, { search: searchFilter || undefined })
          : Promise.resolve([]),
      ])
      setSummary(stats)
      if (mapRes) setSurface(mapRes)
      setAssets(assetRes)
      if (assetRes.length > 0) {
        setKnownCandidates((prev) => {
          const next = new Map(prev)
          for (const a of assetRes) {
            if (a.scope_status === 'candidate') next.set(a.id, a)
          }
          return next
        })
      }
      setEndpoints(epRes)
      setTechnologies(techRes)
    } catch {
      setFailed(true)
    } finally {
      setLoading(false)
    }
  }, [
    id,
    activeTab,
    page,
    scopeFilter,
    assetTypeFilter,
    searchFilter,
    epAssetFilter,
    epTierFilter,
    epCategoryFilter,
    epMethodFilter,
    epHasParams,
    epSort,
  ])

  useEffect(() => {
    void loadData()
  }, [loadData, attempt])

  const groupedTechnologies = useMemo(() => {
    const map = new Map<string, Technology[]>()
    for (const t of technologies) {
      const key =
        techGroupBy === 'asset'
          ? t.asset_value ?? 'Unlinked'
          : (t.normalized_name ?? t.technology_name.toLowerCase())
      const arr = map.get(key) ?? []
      arr.push(t)
      map.set(key, arr)
    }
    return Array.from(map.entries())
  }, [technologies, techGroupBy])

  async function openAssetDetail(assetId: string) {
    try {
      const detail = await reconService.assetDetail(id, assetId)
      setSelectedDetail(detail)
    } catch (err) {
      setNotice(err instanceof Error ? err.message : 'Could not load asset details.')
    }
  }

  async function openPromoteById(assetId: string) {
    const local = assets.find((a) => a.id === assetId)
    if (local) {
      setPromoteTarget(local)
      return
    }
    try {
      const detail = await reconService.assetDetail(id, assetId)
      setPromoteTarget(detail.asset)
    } catch (err) {
      setNotice(err instanceof Error ? err.message : 'Could not load candidate asset.')
    }
  }

  async function handlePromote(payload: {
    scope_type: 'hostname' | 'domain' | 'ip_address'
    scope_value?: string
    notes?: string
  }) {
    if (!promoteTarget) return
    const res = await reconService.promoteAsset(id, promoteTarget.id, {
      confirm_authorization: true,
      ...payload,
    })
    setNotice(
      `Promoted ${res.asset.asset_value} (${res.scope_type}:${res.scope_value}). ` +
        `${res.reclassified_siblings ? `Reclassified ${res.reclassified_siblings} related asset(s). ` : ''}` +
        res.note,
    )
    setSelectedDetail(null)
    setSelectedCandidateIds((prev) => {
      const next = new Set(prev)
      next.delete(promoteTarget.id)
      return next
    })
    retry((n) => n + 1)
  }

  async function handleReject(asset: Asset, createExclusion: boolean) {
    const label = createExclusion ? 'exclude' : 'reject'
    if (!window.confirm(`Mark ${asset.asset_value} as ${label}d?`)) return
    try {
      await reconService.rejectAsset(id, asset.id, { create_exclusion: createExclusion })
      setNotice(`Marked ${asset.asset_value} as ${createExclusion ? 'excluded' : 'rejected'}.`)
      setSelectedDetail(null)
      setSelectedCandidateIds((prev) => {
        const next = new Set(prev)
        next.delete(asset.id)
        return next
      })
      retry((n) => n + 1)
    } catch (err) {
      setNotice(err instanceof Error ? err.message : 'Action failed.')
    }
  }

  async function loadAllCandidates(): Promise<Asset[]> {
    setLoadingAllCandidates(true)
    try {
      const all = await reconService.assets(id, 0, 200, { scope_status: 'candidate' })
      setKnownCandidates((prev) => {
        const next = new Map(prev)
        for (const a of all) next.set(a.id, a)
        return next
      })
      return all
    } finally {
      setLoadingAllCandidates(false)
    }
  }

  async function handleSelectAllCandidates() {
    try {
      const all = await loadAllCandidates()
      setSelectedCandidateIds(new Set(all.map((a) => a.id)))
      if (all.length === 0) {
        setNotice('No candidate assets remain to select.')
      }
    } catch (err) {
      setNotice(err instanceof Error ? err.message : 'Could not load candidate assets.')
    }
  }

  async function handleOpenPromoteAllModal() {
    try {
      const all = await loadAllCandidates()
      if (all.length === 0) {
        setNotice('No candidate assets remain to promote.')
        return
      }
      setSelectedCandidateIds(new Set(all.map((a) => a.id)))
      setBulkModalAssets(all)
    } catch (err) {
      setNotice(err instanceof Error ? err.message : 'Could not load candidate assets.')
    }
  }

  function handleOpenBulkSelectedModal() {
    const ids = Array.from(selectedCandidateIds)
    if (!ids.length) return
    const resolved = ids
      .map((cid) => knownCandidates.get(cid) ?? assets.find((a) => a.id === cid))
      .filter((a): a is Asset => Boolean(a))
    if (resolved.length === 0) {
      void handleOpenPromoteAllModal()
      return
    }
    setBulkModalAssets(resolved)
  }

  async function handleConfirmBulkPromote(payload: { notes?: string }) {
    if (!bulkModalAssets || bulkModalAssets.length === 0) return
    const ids = bulkModalAssets.map((a) => a.id)
    const res = await reconService.promoteBulk(id, ids, undefined, payload.notes)
    const note = res.results[res.results.length - 1]?.note ?? ''
    setSelectedCandidateIds(new Set())
    setKnownCandidates(new Map())
    setBulkModalAssets(null)
    setNotice(`Promoted ${res.promoted_count} candidate asset(s). ${note}`)
    retry((n) => n + 1)
  }

  const pageCandidates = useMemo(
    () => assets.filter((a) => a.scope_status === 'candidate'),
    [assets],
  )
  const allPageCandidatesSelected =
    pageCandidates.length > 0 && pageCandidates.every((a) => selectedCandidateIds.has(a.id))
  const somePageCandidatesSelected =
    pageCandidates.some((a) => selectedCandidateIds.has(a.id)) && !allPageCandidatesSelected

  useEffect(() => {
    if (selectAllRef.current) {
      selectAllRef.current.indeterminate = somePageCandidatesSelected
    }
  }, [somePageCandidatesSelected])

  async function handleReprioritize() {
    try {
      const res = await reconService.reprioritize(id)
      setNotice(`Reprioritized ${res.endpoints_reprioritized} endpoint(s) and updated ${res.assets_updated} asset(s).`)
      retry((n) => n + 1)
    } catch (err) {
      setNotice(err instanceof Error ? err.message : 'Reprioritization failed.')
    }
  }

  async function handleCreateFollowUp() {
    if (!window.confirm('Create a new PENDING follow-up assessment seeded with current scope (including promoted assets)?'))
      return
    try {
      const created = await reconService.createFollowUp(id)
      navigate(`/assessments/${created.id}`)
    } catch (err) {
      setNotice(err instanceof Error ? err.message : 'Could not create follow-up assessment.')
    }
  }

  function switchTab(next: ExplorerTab) {
    setPage(0)
    setActiveTab(next)
  }

  function openCluster(assetId: string, category: string) {
    setEpAssetFilter(assetId)
    setEpCategoryFilter(category)
    setEpTierFilter('')
    setPage(0)
    setActiveTab('endpoints')
  }

  const highCritCount =
    (summary?.endpoint_priority_counts.critical ?? 0) + (summary?.endpoint_priority_counts.high ?? 0)
  const promotedCount = summary?.scope_status_counts.promoted ?? 0
  const inScopeTotal = (summary?.scope_status_counts.in_scope ?? 0) + promotedCount
  const tabTotal =
    activeTab === 'assets'
      ? summary?.assets_total ?? 0
      : activeTab === 'endpoints'
        ? summary?.endpoints_total ?? 0
        : activeTab === 'technologies'
          ? summary?.technologies_total ?? 0
          : 0

  const tabs: { key: ExplorerTab; label: string }[] = [
    { key: 'map', label: 'Surface Map' },
    { key: 'assets', label: `Assets (${summary?.assets_total ?? 0})` },
    { key: 'endpoints', label: `Endpoints (${summary?.endpoints_total ?? 0})` },
    { key: 'technologies', label: `Technologies (${summary?.technologies_total ?? 0})` },
    { key: 'coverage', label: 'Coverage & Caps' },
  ]

  if (loading && !summary) {
    return (
      <div className="flex justify-center py-16">
        <LoadingSpinner size={32} />
      </div>
    )
  }

  if (failed) {
    return (
      <div className="card space-y-3">
        <p role="alert">Could not load the attack surface inventory.</p>
        <button className="btn-secondary" onClick={() => retry((n) => n + 1)}>Retry</button>
        <Link className="ml-4 text-accent" to="/assessments">Assessments</Link>
      </div>
    )
  }

  const canReprioritize = (summary?.assets_total ?? 0) > 0 || (summary?.endpoints_total ?? 0) > 0

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-white">Attack Surface Explorer</h1>
          <p className="text-sm text-gray-500 mt-0.5">
            Canonical Asset → Endpoint ↔ Technology mapping, candidate scope review, and risk-prioritized routes.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={handleReprioritize}
            disabled={!canReprioritize}
            title={
              canReprioritize
                ? 'Recalculates asset exposure scores and endpoint priority tiers in the database (does not rescan targets).'
                : 'No saved assets or endpoints to reprioritize yet.'
            }
            className="btn-secondary text-xs flex items-center gap-1.5"
          >
            <RefreshCw size={13} /> Reprioritize
          </button>
          {(summary?.candidates_pending_review ?? 0) > 0 && (
            <button
              type="button"
              onClick={handleOpenPromoteAllModal}
              disabled={loadingAllCandidates}
              className="btn-secondary text-xs flex items-center gap-1.5 border-amber-500/50 text-amber-300 hover:bg-amber-500/20"
            >
              <ShieldAlert size={13} />
              {loadingAllCandidates
                ? 'Loading candidates...'
                : `Promote All Candidates (${summary?.candidates_pending_review})`}
            </button>
          )}
          {promotedCount > 0 && (
            <button type="button" onClick={handleCreateFollowUp} className="btn-primary text-xs flex items-center gap-1.5">
              <GitBranch size={13} /> Create Follow-Up Assessment
            </button>
          )}
          <Link to={`/assessments/${id}`} className="btn-secondary text-xs">← Assessment</Link>
        </div>
      </div>

      {notice && (
        <div className="rounded border border-cyan-700/50 bg-cyan-900/20 px-3 py-2 text-xs text-cyan-200 flex items-center justify-between gap-3">
          <span>{notice}</span>
          <button type="button" onClick={() => setNotice(null)} aria-label="Dismiss"><X size={14} /></button>
        </div>
      )}

      {summary && (
        <div className="grid grid-cols-2 lg:grid-cols-6 gap-3">
          <StatCard label="Assets" value={summary.assets_total} icon={Server} />
          <StatCard label="In-Scope / Promoted" value={inScopeTotal} icon={ShieldCheck} />
          <StatCard
            label="Candidates"
            value={summary.candidates_pending_review}
            icon={ShieldAlert}
            highlight={summary.candidates_pending_review > 0 ? 'amber' : undefined}
          />
          <StatCard
            label="Critical / High Routes"
            value={highCritCount}
            icon={Globe}
            highlight={highCritCount > 0 ? 'red' : undefined}
          />
          <StatCard label="Technologies" value={summary.technologies_total} icon={Code} />
          <StatCard
            label="Skipped by Cap"
            value={summary.truncated_by_cap}
            icon={Server}
            highlight={summary.truncated_by_cap > 0 ? 'amber' : undefined}
          />
        </div>
      )}

      <div className="border-b border-surface-600">
        <nav className="flex flex-wrap gap-0">
          {tabs.map((tab) => (
            <button
              key={tab.key}
              onClick={() => switchTab(tab.key)}
              className={`px-4 py-2.5 text-sm font-medium border-b-2 transition-colors ${
                activeTab === tab.key
                  ? 'border-accent text-accent'
                  : 'border-transparent text-gray-400 hover:text-gray-200'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </nav>
      </div>

      {/* Filters bar */}
      {(activeTab === 'map' || activeTab === 'assets' || activeTab === 'endpoints' || activeTab === 'technologies') && (
        <div className="flex flex-wrap items-center gap-2 text-xs">
          {(activeTab === 'map' || activeTab === 'assets') && (
            <select
              value={scopeFilter}
              onChange={(e) => {
                setScopeFilter(e.target.value)
                setPage(0)
              }}
              className="input text-xs py-1.5"
              aria-label="Filter by scope status"
            >
              <option value="">All scope states</option>
              <option value="in_scope">In scope</option>
              <option value="promoted">Promoted</option>
              <option value="candidate">Candidate</option>
              <option value="excluded">Excluded</option>
              <option value="rejected">Rejected</option>
            </select>
          )}
          {activeTab === 'assets' && (
            <select
              value={assetTypeFilter}
              onChange={(e) => {
                setAssetTypeFilter(e.target.value)
                setPage(0)
              }}
              className="input text-xs py-1.5"
              aria-label="Filter by asset type"
            >
              <option value="">All asset types</option>
              <option value="http_service">HTTP Service</option>
              <option value="subdomain">Subdomain</option>
              <option value="network_service">Network Service</option>
            </select>
          )}
          {activeTab === 'endpoints' && (
            <>
              <select value={epTierFilter} onChange={(e) => { setEpTierFilter(e.target.value); setPage(0) }} className="input text-xs py-1.5" aria-label="Filter by priority tier">
                <option value="">All priorities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
              <select value={epCategoryFilter} onChange={(e) => { setEpCategoryFilter(e.target.value); setPage(0) }} className="input text-xs py-1.5" aria-label="Filter by category">
                <option value="">All categories</option>
                <option value="admin">Admin</option>
                <option value="auth">Auth</option>
                <option value="api">API</option>
                <option value="file_ops">File Ops</option>
                <option value="payment_pii">Payment / PII</option>
                <option value="dynamic_form">Form</option>
                <option value="redirect_ssrf">Redirect / SSRF</option>
                <option value="injection_sink">Injection Sink</option>
                <option value="source_map">Source Map</option>
                <option value="static_asset">Static Asset</option>
                <option value="general">General</option>
              </select>
              <select value={epMethodFilter} onChange={(e) => { setEpMethodFilter(e.target.value); setPage(0) }} className="input text-xs py-1.5" aria-label="Filter by method">
                <option value="">All methods</option>
                {['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].map((m) => (
                  <option key={m} value={m}>{m}</option>
                ))}
              </select>
              <select value={epSort} onChange={(e) => setEpSort(e.target.value as 'priority_desc' | 'discovered_at' | 'path')} className="input text-xs py-1.5" aria-label="Sort endpoints">
                <option value="priority_desc">Sort: Highest Risk</option>
                <option value="path">Sort: Path</option>
                <option value="discovered_at">Sort: Discovered</option>
              </select>
              <label className="flex items-center gap-1.5 text-gray-300 px-2">
                <input type="checkbox" checked={epHasParams} onChange={(e) => { setEpHasParams(e.target.checked); setPage(0) }} />
                Has params
              </label>
              {epAssetFilter && (
                <button type="button" onClick={() => setEpAssetFilter('')} className="px-2 py-1 rounded bg-surface-700 text-cyan-300">
                  Clear asset filter ×
                </button>
              )}
            </>
          )}
          {activeTab === 'technologies' && (
            <div className="flex gap-1">
              <button
                type="button"
                onClick={() => setTechGroupBy('technology')}
                className={`px-2.5 py-1 rounded border text-xs ${techGroupBy === 'technology' ? 'border-accent text-accent' : 'border-surface-600 text-gray-400'}`}
              >
                Group by Tech
              </button>
              <button
                type="button"
                onClick={() => setTechGroupBy('asset')}
                className={`px-2.5 py-1 rounded border text-xs ${techGroupBy === 'asset' ? 'border-accent text-accent' : 'border-surface-600 text-gray-400'}`}
              >
                Group by Asset
              </button>
            </div>
          )}
          {activeTab !== 'map' && (
            <input
              type="search"
              value={searchFilter}
              onChange={(e) => {
                setSearchFilter(e.target.value)
                setPage(0)
              }}
              placeholder="Search..."
              className="input text-xs py-1.5 ml-auto w-56"
            />
          )}
        </div>
      )}

      <p className="text-xs text-gray-400">Raw evidence and parameter values are withheld from this view.</p>

      {(activeTab === 'assets' || activeTab === 'endpoints') && tabTotal > pageSize && (
        <nav aria-label="Inventory pages" className="flex gap-3 items-center text-sm">
          <button className="btn-secondary text-xs" disabled={!page} onClick={() => setPage((p) => p - 1)}>Previous</button>
          <span className="text-xs text-gray-400">Page {page + 1} of {Math.ceil(tabTotal / pageSize)}</span>
          <button className="btn-secondary text-xs" disabled={(page + 1) * pageSize >= tabTotal} onClick={() => setPage((p) => p + 1)}>Next</button>
        </nav>
      )}

      {/* Surface Map */}
      {activeTab === 'map' && surface && (
        <SurfaceMap
          data={surface}
          onSelectAsset={openAssetDetail}
          onOpenCluster={openCluster}
          onPromoteAssetId={openPromoteById}
        />
      )}

      {/* Assets Tab */}
      {activeTab === 'assets' && (
        <>
          {(selectedCandidateIds.size > 0 || (summary?.candidates_pending_review ?? 0) > 0) && (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded border border-amber-700/50 bg-amber-900/20 px-3 py-2 text-xs">
              <span className="text-amber-200">
                {selectedCandidateIds.size > 0
                  ? `${selectedCandidateIds.size} candidate(s) selected`
                  : `${summary?.candidates_pending_review ?? 0} candidate asset(s) pending scope review`}
              </span>
              <div className="flex flex-wrap gap-2">
                {(summary?.candidates_pending_review ?? 0) > selectedCandidateIds.size && (
                  <button
                    type="button"
                    onClick={handleSelectAllCandidates}
                    disabled={loadingAllCandidates}
                    className="btn-secondary text-xs"
                  >
                    {loadingAllCandidates
                      ? 'Selecting...'
                      : `Select All (${Math.min(summary?.candidates_pending_review ?? 0, 200)})`}
                  </button>
                )}
                {selectedCandidateIds.size > 0 && (
                  <>
                    <button
                      type="button"
                      onClick={handleOpenBulkSelectedModal}
                      className="btn-primary text-xs"
                    >
                      Promote Selected ({selectedCandidateIds.size})
                    </button>
                    <button
                      type="button"
                      onClick={() => setSelectedCandidateIds(new Set())}
                      className="btn-secondary text-xs"
                    >
                      Clear
                    </button>
                  </>
                )}
              </div>
            </div>
          )}
          {assets.length === 0 ? (
            <EmptyState icon={Server} title="No saved assets" description="No records match the current filters." />
          ) : (
            <div className="card p-0 overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b border-surface-600 text-left">
                    <th className="px-3 py-3 w-8">
                      {pageCandidates.length > 0 && (
                        <input
                          ref={selectAllRef}
                          type="checkbox"
                          aria-label="Select all candidates on this page"
                          title="Select all candidates on this page"
                          checked={allPageCandidatesSelected}
                          onChange={(e) => {
                            setSelectedCandidateIds((prev) => {
                              const next = new Set(prev)
                              for (const c of pageCandidates) {
                                if (e.target.checked) next.add(c.id)
                                else next.delete(c.id)
                              }
                              return next
                            })
                          }}
                        />
                      )}
                    </th>
                    <th className="px-3 py-3 text-gray-400 font-medium">Type</th>
                    <th className="px-3 py-3 text-gray-400 font-medium">Value</th>
                    <th className="px-3 py-3 text-gray-400 font-medium">Scope</th>
                    <th className="px-3 py-3 text-gray-400 font-medium">Exposure</th>
                    <th className="px-3 py-3 text-gray-400 font-medium">Linked</th>
                    <th className="px-3 py-3 text-gray-400 font-medium">Scan</th>
                    <th className="px-3 py-3 text-gray-400 font-medium text-right">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {assets.map((asset) => {
                    const isCandidate = asset.scope_status === 'candidate'
                    return (
                      <tr key={asset.id} className="border-b border-surface-700 hover:bg-surface-700/60">
                        <td className="px-3 py-2.5">
                          {isCandidate && (
                            <input
                              type="checkbox"
                              aria-label={`Select ${asset.asset_value}`}
                              checked={selectedCandidateIds.has(asset.id)}
                              onChange={(e) => {
                                setSelectedCandidateIds((prev) => {
                                  const next = new Set(prev)
                                  if (e.target.checked) next.add(asset.id)
                                  else next.delete(asset.id)
                                  return next
                                })
                              }}
                            />
                          )}
                        </td>
                        <td className="px-3 py-2.5">
                          <span className="text-xs bg-surface-600 text-gray-300 px-2 py-0.5 rounded">
                            {asset.asset_type.replace(/_/g, ' ')}
                          </span>
                        </td>
                        <td className="px-3 py-2.5">
                          <button
                            type="button"
                            onClick={() => openAssetDetail(asset.id)}
                            className="font-mono text-xs text-gray-100 hover:text-accent text-left"
                          >
                            {asset.asset_value}
                          </button>
                          {asset.resolved_ips && asset.resolved_ips.length > 0 && (
                            <div className="text-[11px] font-mono text-gray-500">{asset.resolved_ips.join(', ')}</div>
                          )}
                        </td>
                        <td className="px-3 py-2.5"><ScopeBadge status={asset.scope_status} /></td>
                        <td className="px-3 py-2.5 font-mono text-xs text-gray-200">{asset.exposure_score}</td>
                        <td className="px-3 py-2.5 text-xs text-gray-400">
                          {asset.endpoint_count} ep · {asset.technology_count} tech
                        </td>
                        <td className="px-3 py-2.5 text-xs text-gray-400">{asset.scan_status.replace(/_/g, ' ')}</td>
                        <td className="px-3 py-2.5 text-right whitespace-nowrap">
                          {isCandidate && (
                            <div className="inline-flex gap-1.5">
                              <button
                                type="button"
                                onClick={() => setPromoteTarget(asset)}
                                className="px-2 py-0.5 rounded text-xs bg-amber-500/20 text-amber-300 border border-amber-500/40 hover:bg-amber-500/30"
                              >
                                Promote
                              </button>
                              <button
                                type="button"
                                onClick={() => handleReject(asset, false)}
                                className="px-2 py-0.5 rounded text-xs bg-surface-700 text-gray-300 hover:bg-surface-600"
                              >
                                Reject
                              </button>
                            </div>
                          )}
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}

      {/* Endpoints Tab */}
      {activeTab === 'endpoints' && (
        endpoints.length === 0 ? (
          <EmptyState icon={Globe} title="No saved endpoints" description="No routes match the current filters." />
        ) : (
          <div className="card p-0 overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-surface-600 text-left">
                  <th className="px-3 py-3 text-gray-400 font-medium w-24">Priority</th>
                  <th className="px-3 py-3 text-gray-400 font-medium w-20">Method</th>
                  <th className="px-3 py-3 text-gray-400 font-medium">URL</th>
                  <th className="px-3 py-3 text-gray-400 font-medium">Category</th>
                  <th className="px-3 py-3 text-gray-400 font-medium">Status</th>
                  <th className="px-3 py-3 text-gray-400 font-medium">Asset</th>
                  <th className="px-3 py-3 text-gray-400 font-medium w-8"></th>
                </tr>
              </thead>
              <tbody>
                {endpoints.map((ep) => (
                  <Fragment key={ep.id}>
                    <tr
                      className="border-b border-surface-700 hover:bg-surface-700/60 cursor-pointer"
                      onClick={() => setExpandedEp(expandedEp === ep.id ? null : ep.id)}
                    >
                      <td className="px-3 py-2.5"><PriorityBadge score={ep.priority_score} tier={ep.priority_tier} /></td>
                      <td className="px-3 py-2.5"><MethodBadge method={ep.http_method} /></td>
                      <td className="px-3 py-2.5 font-mono text-xs text-gray-200 max-w-sm truncate">{ep.url}</td>
                      <td className="px-3 py-2.5 text-xs text-gray-300 capitalize">{(ep.endpoint_category ?? 'general').replace(/_/g, ' ')}</td>
                      <td className="px-3 py-2.5 text-xs text-gray-400">{ep.status_code ?? '—'}</td>
                      <td className="px-3 py-2.5 text-xs font-mono text-gray-400 max-w-[160px] truncate">{ep.asset_value ?? '—'}</td>
                      <td className="px-3 py-2.5 text-gray-500">
                        {expandedEp === ep.id ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                      </td>
                    </tr>
                    {expandedEp === ep.id && (
                      <tr className="bg-surface-900 border-b border-surface-700">
                        <td colSpan={7} className="px-6 py-4 space-y-3 text-xs text-gray-300">
                          <PriorityBreakdown score={ep.priority_score} tier={ep.priority_tier} reasons={ep.priority_reasons} />
                          <div className="grid sm:grid-cols-2 gap-2 pt-2 border-t border-surface-700">
                            <div><span className="text-gray-500">Path:</span> <span className="font-mono">{ep.path}</span></div>
                            <div><span className="text-gray-500">Sources:</span> {(ep.discovery_sources ?? [ep.discovery_source]).filter(Boolean).join(', ') || '—'}</div>
                            {ep.discovered_from_url && (
                              <div className="sm:col-span-2"><span className="text-gray-500">Discovered from:</span> <span className="font-mono text-gray-400">{ep.discovered_from_url}</span></div>
                            )}
                            <div>
                              <span className="text-gray-500">Auth boundary:</span>{' '}
                              {ep.authentication_required === true ? `Required (${ep.auth_inference_source ?? 'inferred'})` : ep.authentication_required === false ? 'Not required' : `Unverified (${ep.auth_inference_source ?? 'unverified'})`}
                            </div>
                            {ep.content_type && <div><span className="text-gray-500">Content-Type:</span> {ep.content_type}</div>}
                          </div>
                          {ep.parameter_metadata && ep.parameter_metadata.length > 0 && (
                            <div className="pt-2 border-t border-surface-700 space-y-1">
                              <div className="text-gray-500">Parameters (names & risk tags only — values withheld):</div>
                              <div className="flex flex-wrap gap-1.5">
                                {ep.parameter_metadata.map((pm) => (
                                  <span key={pm.name} className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-surface-800 border border-surface-600 font-mono text-[11px]">
                                    <span className="text-gray-100">{pm.name}</span>
                                    <span className="text-gray-500">({pm.locations.join('/')})</span>
                                    {pm.risk_tags.map((rt) => (
                                      <span key={rt} className="px-1 rounded bg-amber-900/40 text-amber-300 font-sans text-[10px]">
                                        {rt.replace(/_/g, ' ')}
                                      </span>
                                    ))}
                                  </span>
                                ))}
                              </div>
                            </div>
                          )}
                          {ep.technologies.length > 0 && (
                            <div className="pt-2 border-t border-surface-700 flex flex-wrap items-center gap-1.5">
                              <span className="text-gray-500">Linked technologies:</span>
                              {ep.technologies.map((t) => (
                                <span key={t.id} className="px-2 py-0.5 rounded-full bg-surface-800 border border-surface-600 text-gray-200 text-[11px]">
                                  {t.technology_name}{t.version ? ` ${t.version}` : ''}
                                </span>
                              ))}
                            </div>
                          )}
                        </td>
                      </tr>
                    )}
                  </Fragment>
                ))}
              </tbody>
            </table>
          </div>
        )
      )}

      {/* Technologies Tab */}
      {activeTab === 'technologies' && (
        groupedTechnologies.length === 0 ? (
          <EmptyState icon={Code} title="No saved technologies" description="No records match the current filters." />
        ) : (
          <div className="space-y-4">
            {groupedTechnologies.map(([groupKey, items]) => (
              <div key={groupKey} className="card space-y-3">
                <div className="flex items-center justify-between border-b border-surface-700 pb-2">
                  <h3 className="text-sm font-medium text-white font-mono">
                    {techGroupBy === 'technology' ? items[0]?.technology_name : groupKey}
                  </h3>
                  <span className="text-xs text-gray-400">
                    {techGroupBy === 'technology' ? `Seen on ${items.length} asset(s)` : `${items.length} technolog(ies)`}
                  </span>
                </div>
                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2.5">
                  {items.map((tech) => (
                    <div key={tech.id} className="rounded bg-surface-900/70 border border-surface-700 p-3 space-y-1 text-xs">
                      <div className="flex items-start justify-between gap-2">
                        <div>
                          <p className="font-medium text-gray-100">{tech.technology_name}</p>
                          {tech.version && <p className="font-mono text-gray-400">{tech.version}</p>}
                        </div>
                        <span className="flex items-center gap-1 text-gray-500">
                          <span className={`w-1.5 h-1.5 rounded-full ${confidenceDot[tech.confidence ?? ''] ?? 'bg-gray-600'}`} />
                          {tech.confidence ?? '—'}
                        </span>
                      </div>
                      {tech.category && <p className="text-gray-400">{tech.category}</p>}
                      {techGroupBy === 'technology' && (
                        <p className="font-mono text-gray-500 truncate">{tech.asset_value ?? 'Unlinked'}</p>
                      )}
                      <p className="text-gray-500">
                        {(tech.detection_sources ?? [tech.detection_source]).filter(Boolean).join(', ') || '—'}
                        {tech.endpoint_count > 0 ? ` · ${tech.endpoint_count} route(s)` : ''}
                      </p>
                    </div>
                  ))}
                </div>
              </div>
            ))}
          </div>
        )
      )}

      {/* Coverage & Caps Tab */}
      {activeTab === 'coverage' && summary && <CoverageTab assets={assets} summary={summary} />}

      {/* Asset Detail Slide-Over */}
      {selectedDetail && (
        <div className="fixed inset-0 z-40 flex justify-end bg-black/50" role="dialog" aria-modal="true">
          <div className="w-full max-w-lg bg-surface-800 border-l border-surface-600 h-full overflow-y-auto p-5 space-y-4">
            <div className="flex items-start justify-between gap-3">
              <div className="min-w-0">
                <h2 className="font-mono text-sm font-semibold text-white break-all">{selectedDetail.asset.asset_value}</h2>
                <div className="flex flex-wrap gap-2 mt-1.5">
                  <ScopeBadge status={selectedDetail.asset.scope_status} />
                  <span className="text-xs px-2 py-0.5 rounded bg-surface-700 text-gray-300">
                    Exposure {selectedDetail.asset.exposure_score}
                  </span>
                  <span className="text-xs px-2 py-0.5 rounded bg-surface-700 text-gray-400">
                    {selectedDetail.asset.scan_status.replace(/_/g, ' ')}
                  </span>
                </div>
              </div>
              <button type="button" onClick={() => setSelectedDetail(null)} className="text-gray-400 hover:text-white" aria-label="Close inspector">
                <X size={18} />
              </button>
            </div>

            {selectedDetail.asset.scope_status === 'candidate' && (
              <div className="flex gap-2">
                <button type="button" onClick={() => setPromoteTarget(selectedDetail.asset)} className="btn-primary text-xs">
                  Promote to Scope
                </button>
                <button type="button" onClick={() => handleReject(selectedDetail.asset, false)} className="btn-secondary text-xs">
                  Reject
                </button>
                <button type="button" onClick={() => handleReject(selectedDetail.asset, true)} className="btn-secondary text-xs">
                  Exclude
                </button>
              </div>
            )}

            <div className="text-xs space-y-1 border-t border-surface-700 pt-3">
              <div><span className="text-gray-500">Type:</span> {selectedDetail.asset.asset_type.replace(/_/g, ' ')}</div>
              {selectedDetail.asset.resolved_ips && selectedDetail.asset.resolved_ips.length > 0 && (
                <div><span className="text-gray-500">DNS IPs:</span> <span className="font-mono">{selectedDetail.asset.resolved_ips.join(', ')}</span></div>
              )}
              {selectedDetail.asset.canonical_name && (
                <div><span className="text-gray-500">CNAME:</span> <span className="font-mono">{selectedDetail.asset.canonical_name}</span></div>
              )}
              {selectedDetail.parent && (
                <div><span className="text-gray-500">Parent:</span> <span className="font-mono">{selectedDetail.parent.asset_value}</span></div>
              )}
              {selectedDetail.asset.promoted_by && (
                <div><span className="text-gray-500">Promoted by:</span> {selectedDetail.asset.promoted_by}</div>
              )}
            </div>

            <div className="border-t border-surface-700 pt-3 space-y-2">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-gray-400">
                Technologies ({selectedDetail.technologies.length})
              </h3>
              {selectedDetail.technologies.length === 0 ? (
                <p className="text-xs text-gray-500">None linked.</p>
              ) : (
                <div className="flex flex-wrap gap-1.5">
                  {selectedDetail.technologies.map((t) => (
                    <span key={t.id} className="text-xs px-2 py-0.5 rounded-full bg-surface-700 text-gray-200">
                      {t.technology_name}{t.version ? ` ${t.version}` : ''}
                    </span>
                  ))}
                </div>
              )}
            </div>

            <div className="border-t border-surface-700 pt-3 space-y-2">
              <div className="flex items-center justify-between">
                <h3 className="text-xs font-semibold uppercase tracking-wide text-gray-400">
                  Top Prioritized Endpoints ({selectedDetail.top_endpoints.length})
                </h3>
                <button
                  type="button"
                  onClick={() => {
                    setEpAssetFilter(selectedDetail.asset.id)
                    setSelectedDetail(null)
                    switchTab('endpoints')
                  }}
                  className="text-xs text-accent hover:underline"
                >
                  View all →
                </button>
              </div>
              {selectedDetail.top_endpoints.length === 0 ? (
                <p className="text-xs text-gray-500">None linked.</p>
              ) : (
                <ul className="space-y-1.5 text-xs">
                  {selectedDetail.top_endpoints.map((ep) => (
                    <li key={ep.id} className="flex items-center gap-2 bg-surface-900 rounded px-2.5 py-1.5">
                      <PriorityBadge score={ep.priority_score} tier={ep.priority_tier} />
                      <MethodBadge method={ep.http_method} />
                      <span className="font-mono text-gray-200 truncate">{ep.path}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Promote Modal */}
      {promoteTarget && (
        <PromoteAssetModal
          asset={promoteTarget}
          onClose={() => setPromoteTarget(null)}
          onConfirm={handlePromote}
        />
      )}

      {/* Bulk Promote Modal */}
      {bulkModalAssets && (
        <BulkPromoteModal
          assets={bulkModalAssets}
          totalCandidates={summary?.candidates_pending_review ?? bulkModalAssets.length}
          onClose={() => setBulkModalAssets(null)}
          onConfirm={handleConfirmBulkPromote}
        />
      )}
    </div>
  )
}

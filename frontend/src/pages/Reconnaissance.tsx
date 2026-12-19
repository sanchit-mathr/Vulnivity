import { Fragment, useEffect, useState } from 'react'
import { useParams, Link } from 'react-router-dom'
import { Globe, Server, Code, ChevronDown, ChevronRight } from 'lucide-react'
import { reconService, Asset, DiscoveredEndpoint, Technology, ReconSummary } from '../services/reconService'
import LoadingSpinner from '../components/common/LoadingSpinner'
import EmptyState from '../components/common/EmptyState'

const methodColors: Record<string, string> = {
  GET: 'bg-blue-900/40 text-blue-300',
  POST: 'bg-green-900/40 text-green-300',
  PUT: 'bg-yellow-900/40 text-yellow-300',
  PATCH: 'bg-orange-900/40 text-orange-300',
  DELETE: 'bg-red-900/40 text-red-300',
  HEAD: 'bg-purple-900/40 text-purple-300',
  OPTIONS: 'bg-gray-700 text-gray-400',
}

const confidenceDot: Record<string, string> = {
  high: 'bg-green-400',
  medium: 'bg-yellow-400',
  low: 'bg-gray-500',
}

function MethodBadge({ method }: { method: string }) {
  const cls = methodColors[method] ?? 'bg-gray-700 text-gray-300'
  return (
    <span className={`inline-block px-1.5 py-0.5 rounded text-xs font-mono font-bold ${cls}`}>
      {method}
    </span>
  )
}

function StatCard({ label, value, icon: Icon }: { label: string; value: number; icon: React.ElementType }) {
  return (
    <div className="card flex items-center gap-4">
      <div className="p-3 bg-surface-700 rounded-lg">
        <Icon size={18} className="text-accent" />
      </div>
      <div>
        <p className="text-2xl font-bold text-white">{value}</p>
        <p className="text-xs text-gray-400">{label}</p>
      </div>
    </div>
  )
}

export default function Reconnaissance() {
  const { id } = useParams<{ id: string }>()
  return <Inventory key={id} id={id!} />
}

const pageSize = 25

function Inventory({ id }: { id: string }) {
  const [page, setPage] = useState(0)
  const [summary, setSummary] = useState<ReconSummary | null>(null)
  const [assets, setAssets] = useState<Asset[]>([])
  const [endpoints, setEndpoints] = useState<DiscoveredEndpoint[]>([])
  const [technologies, setTechnologies] = useState<Technology[]>([])
  const [loading, setLoading] = useState(true)
  const [activeTab, setActiveTab] = useState<'assets' | 'endpoints' | 'technologies'>('assets')
  const [expandedEp, setExpandedEp] = useState<string | null>(null)

  const [attempt, retry] = useState(0)
  const [failed, setFailed] = useState(false)

  useEffect(() => {
    if (!id) return
    let current = true
    setLoading(true)
    setFailed(false)
    setExpandedEp(null)
    const skip = page * pageSize
    Promise.all([
      reconService.summary(id),
      activeTab === 'assets' ? reconService.assets(id, skip, pageSize) : [],
      activeTab === 'endpoints' ? reconService.endpoints(id, skip, pageSize) : [],
      activeTab === 'technologies' ? reconService.technologies(id, skip, pageSize) : [],
    ]).then(([stats, inventory, urls, tech]) => {
      if (!current) return
      const total = stats[`${activeTab}_total`]
      if (page && skip >= total) setPage(Math.max(0, Math.ceil(total / pageSize) - 1))
      setSummary(stats)
      setAssets(inventory)
      setEndpoints(urls)
      setTechnologies(tech)
    }).catch(() => {
      if (current) setFailed(true)
    }).finally(() => {
      if (current) setLoading(false)
    })
    return () => { current = false }
  }, [id, attempt, activeTab, page])

  if (loading) return <div className="flex justify-center py-16"><LoadingSpinner size={32} /></div>
  if (failed) return (
    <div className="card space-y-3">
      <p role="alert">Could not load the saved inventory. Counts are unavailable.</p>
      <button className="btn-secondary" onClick={() => retry(n => n + 1)}>Retry</button>
      <Link className="ml-4 text-accent" to="/assessments">Assessments</Link>
    </div>
  )

  const total = summary?.[`${activeTab}_total`] ?? 0
  function navigateInventory(nextPage: number, tab = activeTab) {
    if (page === nextPage && activeTab === tab) return
    setLoading(true)
    setPage(nextPage)
    setActiveTab(tab)
  }

  const tabs = [
    { key: 'assets' as const, label: `Assets (${summary?.assets_total ?? 0})` },
    { key: 'endpoints' as const, label: `Endpoints (${summary?.endpoints_total ?? 0})` },
    { key: 'technologies' as const, label: `Technologies (${summary?.technologies_total ?? 0})` },
  ]

  return (
    <div className="space-y-5">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-semibold text-white">Reconnaissance</h1>
          <p className="text-sm text-gray-500 mt-0.5">Assets, endpoints, and technologies discovered during the assessment.</p>
        </div>
        <Link to={`/assessments/${id}`} className="btn-secondary text-sm">← Assessment</Link>
      </div>

      {/* Summary stats */}
      {summary && (
        <div className="grid sm:grid-cols-3 gap-4">
          <StatCard label="Assets" value={summary.assets_total} icon={Server} />
          <StatCard label="Endpoints" value={summary.endpoints_total} icon={Globe} />
          <StatCard label="Technologies" value={summary.technologies_total} icon={Code} />
        </div>
      )}

      {/* Tabs */}
      <div className="border-b border-surface-600">
        <nav className="flex flex-wrap gap-0">
          {tabs.map(tab => (
            <button
              key={tab.key}
              onClick={() => navigateInventory(0, tab.key)}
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

      <p className="text-xs text-gray-400">Raw evidence and query values are withheld from this view.</p>
      {total > pageSize && (
        <nav aria-label="Inventory pages" className="flex gap-3 items-center text-sm">
          <button className="btn-secondary" disabled={!page} onClick={() => navigateInventory(page - 1)}>Previous</button>
          <span>Page {page + 1} of {Math.ceil(total / pageSize)}</span>
          <button className="btn-secondary" disabled={(page + 1) * pageSize >= total} onClick={() => navigateInventory(page + 1)}>Next</button>
        </nav>
      )}

      {/* Assets */}
      {activeTab === 'assets' && (
        assets.length === 0
          ? <EmptyState icon={Server} title="No saved assets" description="No records saved for this assessment." />
          : (
            <div className="card p-0 overflow-hidden">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b border-surface-600 text-left">
                    <th className="px-4 py-3 text-gray-400 font-medium">Type</th>
                    <th className="px-4 py-3 text-gray-400 font-medium">Value</th>
                    <th className="px-4 py-3 text-gray-400 font-medium">Source</th>
                    <th className="px-4 py-3 text-gray-400 font-medium">Confidence</th>
                    <th className="px-4 py-3 text-gray-400 font-medium">Evidence</th>
                  </tr>
                </thead>
                <tbody>
                  {assets.map(asset => (
                    <tr key={asset.id} className="border-b border-surface-700 hover:bg-surface-700">
                      <td className="px-4 py-2.5">
                        <span className="text-xs bg-surface-600 text-gray-300 px-2 py-0.5 rounded">
                          {asset.asset_type.replace(/_/g, ' ')}
                        </span>
                      </td>
                      <td className="px-4 py-2.5 font-mono text-xs text-gray-200 max-w-xs truncate">
                        {asset.asset_value}
                      </td>
                      <td className="px-4 py-2.5 text-gray-500 text-xs">{asset.discovery_source ?? '—'}</td>
                      <td className="px-4 py-2.5">
                        <span className="flex items-center gap-1.5 text-xs text-gray-300">
                          <span className={`w-1.5 h-1.5 rounded-full ${confidenceDot[asset.confidence ?? ''] ?? 'bg-gray-600'}`} />
                          {asset.confidence ?? '—'}
                        </span>
                      </td>
                      <td className="px-4 py-2.5 text-gray-500 text-xs max-w-sm truncate">{asset.evidence ?? '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )
      )}

      {/* Endpoints */}
      {activeTab === 'endpoints' && (
        endpoints.length === 0
          ? <EmptyState icon={Globe} title="No saved endpoints" description="An empty inventory does not establish coverage. Check the assessment history for recorded source outcomes." />
          : (
            <div className="card p-0 overflow-hidden">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b border-surface-600 text-left">
                    <th className="px-4 py-3 text-gray-400 font-medium w-20">Method</th>
                    <th className="px-4 py-3 text-gray-400 font-medium">URL</th>
                    <th className="px-4 py-3 text-gray-400 font-medium w-16">Status</th>
                    <th className="px-4 py-3 text-gray-400 font-medium w-28">Source</th>
                    <th className="px-4 py-3 text-gray-400 font-medium w-10"></th>
                  </tr>
                </thead>
                <tbody>
                  {endpoints.map(ep => (
                    <Fragment key={ep.id}>
                      <tr
                        className="border-b border-surface-700 hover:bg-surface-700 cursor-pointer"
                        onClick={() => setExpandedEp(expandedEp === ep.id ? null : ep.id)}
                      >
                        <td className="px-4 py-2.5"><MethodBadge method={ep.http_method} /></td>
                        <td className="px-4 py-2.5 font-mono text-xs text-gray-200 max-w-sm truncate">{ep.url}</td>
                        <td className="px-4 py-2.5 text-xs text-gray-400">{ep.status_code ?? '—'}</td>
                        <td className="px-4 py-2.5 text-xs text-gray-500">{ep.discovery_source ?? '—'}</td>
                        <td className="px-4 py-2.5 text-gray-500">
                          {expandedEp === ep.id ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                        </td>
                      </tr>
                      {expandedEp === ep.id && (
                        <tr key={`${ep.id}-detail`} className="bg-surface-900">
                          <td colSpan={5} className="px-6 py-3 text-xs text-gray-400 space-y-1">
                            <div><span className="text-gray-500">Path:</span> <span className="font-mono">{ep.path}</span></div>
                            {ep.content_type && <div><span className="text-gray-500">Content-Type:</span> {ep.content_type}</div>}
                            {ep.authentication_required !== null && (
                              <div><span className="text-gray-500">Auth required:</span> {ep.authentication_required ? 'Yes' : 'No'}</div>
                            )}
                            {ep.parameters && Object.keys(ep.parameters).length > 0 && (
                              <div>
                                <span className="text-gray-500">Parameters:</span>{' '}
                                <span className="font-mono">{Object.keys(ep.parameters).join(', ')}</span>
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

      {/* Technologies */}
      {activeTab === 'technologies' && (
        technologies.length === 0
          ? <EmptyState icon={Code} title="No saved technologies" description="No records saved for this assessment." />
          : (
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
              {technologies.map(tech => (
                <div key={tech.id} className="card space-y-1.5">
                  <div className="flex items-start justify-between">
                    <div>
                      <p className="font-medium text-gray-200">{tech.technology_name}</p>
                      {tech.version && <p className="text-xs text-gray-500 font-mono">{tech.version}</p>}
                    </div>
                    <span className="flex items-center gap-1 text-xs text-gray-500">
                      <span className={`w-1.5 h-1.5 rounded-full ${confidenceDot[tech.confidence ?? ''] ?? 'bg-gray-600'}`} />
                      {tech.confidence}
                    </span>
                  </div>
                  <p className="text-xs text-gray-500 truncate">{tech.evidence ?? '—'}</p>
                  <p className="text-xs text-gray-600">{tech.detection_source}</p>
                </div>
              ))}
            </div>
          )
      )}
    </div>
  )
}

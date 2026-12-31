import { useMemo, useState } from 'react'
import { ChevronDown, ChevronRight, Code, Globe, Layers, Network, Server, ShieldCheck, ShieldAlert } from 'lucide-react'
import type { AttackSurfaceResponse, SurfaceNode, ScopeStatus } from '../../services/reconService'

const scopeBadgeClasses: Record<ScopeStatus, string> = {
  in_scope: 'bg-emerald-900/40 text-emerald-300 border-emerald-700/50',
  promoted: 'bg-cyan-900/40 text-cyan-300 border-cyan-700/50',
  candidate: 'bg-amber-900/40 text-amber-300 border-amber-700/50',
  out_of_scope: 'bg-gray-700/60 text-gray-300 border-gray-600',
  excluded: 'bg-red-900/40 text-red-300 border-red-700/50',
  rejected: 'bg-surface-700 text-gray-400 border-surface-600',
}

const tierClasses: Record<string, string> = {
  critical: 'bg-red-900/40 text-red-300 border-red-700/50',
  high: 'bg-orange-900/40 text-orange-300 border-orange-700/50',
  medium: 'bg-yellow-900/40 text-yellow-300 border-yellow-700/50',
  low: 'bg-surface-700 text-gray-300 border-surface-600',
}

function assetIcon(assetType: string | null) {
  if (assetType === 'http_service') return Globe
  if (assetType === 'network_service') return Network
  return Server
}

export default function SurfaceMap({
  data,
  onSelectAsset,
  onOpenCluster,
  onPromoteAssetId,
}: {
  data: AttackSurfaceResponse
  onSelectAsset: (assetId: string) => void
  onOpenCluster: (assetId: string, category: string) => void
  onPromoteAssetId: (assetId: string) => void
}) {
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set())

  const { roots, childrenByParent, techsByAsset, clustersByAsset } = useMemo(() => {
    const assetNodes = data.nodes.filter((n) => n.node_type === 'asset')
    const assetIds = new Set(assetNodes.map((n) => n.id))
    const byParent = new Map<string, SurfaceNode[]>()
    const rootList: SurfaceNode[] = []
    for (const node of assetNodes) {
      if (node.parent_id && assetIds.has(node.parent_id)) {
        const arr = byParent.get(node.parent_id) ?? []
        arr.push(node)
        byParent.set(node.parent_id, arr)
      } else {
        rootList.push(node)
      }
    }
    const tByAsset = new Map<string, SurfaceNode[]>()
    const cByAsset = new Map<string, SurfaceNode[]>()
    for (const node of data.nodes) {
      if (node.node_type === 'technology' && node.parent_id) {
        const arr = tByAsset.get(node.parent_id) ?? []
        arr.push(node)
        tByAsset.set(node.parent_id, arr)
      } else if (node.node_type === 'endpoint_cluster' && node.parent_id) {
        const arr = cByAsset.get(node.parent_id) ?? []
        arr.push(node)
        cByAsset.set(node.parent_id, arr)
      }
    }
    return { roots: rootList, childrenByParent: byParent, techsByAsset: tByAsset, clustersByAsset: cByAsset }
  }, [data.nodes])

  function toggle(nodeId: string) {
    setCollapsed((prev) => {
      const next = new Set(prev)
      if (next.has(nodeId)) next.delete(nodeId)
      else next.add(nodeId)
      return next
    })
  }

  function renderNode(node: SurfaceNode, depth: number) {
    const Icon = assetIcon(node.asset_type)
    const kids = childrenByParent.get(node.id) ?? []
    const techs = techsByAsset.get(node.id) ?? []
    const clusters = (clustersByAsset.get(node.id) ?? []).sort((a, b) => b.score - a.score)
    const hasDetails = kids.length > 0 || techs.length > 0 || clusters.length > 0
    const isCollapsed = collapsed.has(node.id)
    const scopeCls = node.scope_status ? scopeBadgeClasses[node.scope_status] : scopeBadgeClasses.candidate
    const ips = Array.isArray(node.metadata.resolved_ips) ? (node.metadata.resolved_ips as string[]) : []
    const cname = typeof node.metadata.canonical_name === 'string' ? node.metadata.canonical_name : null

    return (
      <div key={node.id} className={depth > 0 ? 'ml-6 pl-4 border-l border-surface-600/80 relative' : ''}>
        {depth > 0 && <span className="absolute left-0 top-5 w-4 h-px bg-surface-600/80" aria-hidden="true" />}
        <div className="mb-2.5 rounded-lg border border-surface-600 bg-surface-800/90 hover:border-accent/50 transition-colors p-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 min-w-0">
              {hasDetails ? (
                <button
                  type="button"
                  onClick={() => toggle(node.id)}
                  className="text-gray-400 hover:text-white p-0.5"
                  aria-label={isCollapsed ? 'Expand node' : 'Collapse node'}
                >
                  {isCollapsed ? <ChevronRight size={15} /> : <ChevronDown size={15} />}
                </button>
              ) : (
                <span className="w-4" />
              )}
              <div className="p-1.5 rounded bg-surface-700">
                <Icon size={14} className={node.is_primary ? 'text-accent' : 'text-gray-300'} />
              </div>
              <button
                type="button"
                onClick={() => node.asset_id && onSelectAsset(node.asset_id)}
                className="font-mono text-xs text-gray-100 hover:text-accent truncate text-left"
              >
                {node.label}
              </button>
              {node.is_primary && (
                <span className="text-[10px] uppercase tracking-wide px-1.5 py-0.5 rounded bg-accent/20 text-accent font-semibold">
                  Primary
                </span>
              )}
              {node.scope_status && (
                <span className={`inline-flex items-center gap-1 px-1.5 py-0.5 rounded border text-[11px] font-medium ${scopeCls}`}>
                  {node.scope_status === 'in_scope' || node.scope_status === 'promoted' ? (
                    <ShieldCheck size={11} />
                  ) : (
                    <ShieldAlert size={11} />
                  )}
                  {node.scope_status.replace(/_/g, ' ')}
                </span>
              )}
              {node.scan_status && node.scan_status !== 'not_scanned' && (
                <span className="text-[11px] px-1.5 py-0.5 rounded bg-surface-700 text-gray-400">
                  {node.scan_status.replace(/_/g, ' ')}
                </span>
              )}
            </div>

            <div className="flex items-center gap-2 text-xs">
              <span className="text-gray-400">
                Exposure <span className="font-mono font-semibold text-gray-200">{node.score}</span>
              </span>
              {node.scope_status === 'candidate' && node.asset_id && (
                <button
                  type="button"
                  onClick={() => onPromoteAssetId(node.asset_id!)}
                  className="px-2 py-0.5 rounded text-xs font-medium bg-amber-500/20 text-amber-300 hover:bg-amber-500/30 border border-amber-500/40"
                >
                  Promote
                </button>
              )}
            </div>
          </div>

          {(ips.length > 0 || cname) && (
            <div className="mt-1.5 ml-8 flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-gray-400">
              {ips.length > 0 && <span>DNS: <span className="font-mono text-gray-300">{ips.join(', ')}</span></span>}
              {cname && <span>CNAME: <span className="font-mono text-gray-300">{cname}</span></span>}
            </div>
          )}

          {!isCollapsed && (techs.length > 0 || clusters.length > 0) && (
            <div className="mt-2.5 ml-8 space-y-2">
              {techs.length > 0 && (
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="text-[11px] text-gray-500 flex items-center gap-1 mr-1">
                    <Code size={11} /> Stack:
                  </span>
                  {techs.map((t) => (
                    <span
                      key={t.id}
                      className="text-[11px] px-2 py-0.5 rounded-full bg-surface-700/90 text-gray-200 border border-surface-600"
                      title={t.category ?? undefined}
                    >
                      {t.label}
                    </span>
                  ))}
                </div>
              )}

              {clusters.length > 0 && (
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="text-[11px] text-gray-500 flex items-center gap-1 mr-1">
                    <Layers size={11} /> Routes:
                  </span>
                  {clusters.map((c) => {
                    const cCls = tierClasses[c.priority_tier ?? 'low'] ?? tierClasses.low
                    return (
                      <button
                        key={c.id}
                        type="button"
                        onClick={() => c.asset_id && c.category && onOpenCluster(c.asset_id, c.category)}
                        className={`text-[11px] px-2 py-0.5 rounded border hover:brightness-125 transition ${cCls}`}
                      >
                        {c.label} · max {c.score}
                      </button>
                    )
                  })}
                </div>
              )}
            </div>
          )}
        </div>

        {!isCollapsed && kids.length > 0 && (
          <div>{kids.map((kid) => renderNode(kid, depth + 1))}</div>
        )}
      </div>
    )
  }

  return (
    <div className="space-y-3">
      {data.truncated && (
        <div className="rounded border border-amber-700/50 bg-amber-900/20 px-3 py-2 text-xs text-amber-200">
          Surface map capped at {data.max_nodes} nodes for readability. Use filters or the Assets/Endpoints tables to inspect all records.
        </div>
      )}
      {roots.length === 0 ? (
        <div className="card text-center py-10 text-sm text-gray-400">
          No attack surface nodes match the active filters.
        </div>
      ) : (
        <div className="space-y-2">{roots.map((r) => renderNode(r, 0))}</div>
      )}
    </div>
  )
}

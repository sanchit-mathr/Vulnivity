import { AlertTriangle, CheckCircle2, Clock, MinusCircle, XCircle } from 'lucide-react'
import type { Asset, ReconSummary, ScanStatus } from '../../services/reconService'

const statusMeta: Record<ScanStatus, { label: string; icon: React.ElementType; cls: string }> = {
  scanned: { label: 'Scanned', icon: CheckCircle2, cls: 'text-emerald-300 bg-emerald-900/30 border-emerald-700/40' },
  partial: { label: 'Partial', icon: AlertTriangle, cls: 'text-amber-300 bg-amber-900/30 border-amber-700/40' },
  skipped_cap: { label: 'Skipped (Profile Cap)', icon: Clock, cls: 'text-orange-300 bg-orange-900/30 border-orange-700/40' },
  skipped_scope: { label: 'Skipped (Out of Scope)', icon: MinusCircle, cls: 'text-gray-300 bg-surface-700 border-surface-600' },
  failed: { label: 'Failed', icon: XCircle, cls: 'text-red-300 bg-red-900/30 border-red-700/40' },
  not_scanned: { label: 'Not Scanned', icon: Clock, cls: 'text-gray-400 bg-surface-700 border-surface-600' },
}

export default function CoverageTab({
  assets,
  summary,
}: {
  assets: Asset[]
  summary: ReconSummary
}) {
  return (
    <div className="space-y-4">
      <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="card">
          <p className="text-xs text-gray-400">Orphaned Endpoints</p>
          <p className={`text-xl font-bold ${summary.orphaned_endpoints > 0 ? 'text-amber-300' : 'text-emerald-300'}`}>
            {summary.orphaned_endpoints}
          </p>
        </div>
        <div className="card">
          <p className="text-xs text-gray-400">Orphaned Technologies</p>
          <p className={`text-xl font-bold ${summary.orphaned_technologies > 0 ? 'text-amber-300' : 'text-emerald-300'}`}>
            {summary.orphaned_technologies}
          </p>
        </div>
        <div className="card">
          <p className="text-xs text-gray-400">Candidates Pending Review</p>
          <p className={`text-xl font-bold ${summary.candidates_pending_review > 0 ? 'text-amber-300' : 'text-gray-200'}`}>
            {summary.candidates_pending_review}
          </p>
        </div>
        <div className="card">
          <p className="text-xs text-gray-400">Skipped by Profile Cap</p>
          <p className={`text-xl font-bold ${summary.truncated_by_cap > 0 ? 'text-orange-300' : 'text-gray-200'}`}>
            {summary.truncated_by_cap}
          </p>
        </div>
      </div>

      <div className="card p-0 overflow-hidden">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-surface-600 text-left">
              <th className="px-4 py-3 text-gray-400 font-medium">Asset</th>
              <th className="px-4 py-3 text-gray-400 font-medium">Type</th>
              <th className="px-4 py-3 text-gray-400 font-medium">Scope</th>
              <th className="px-4 py-3 text-gray-400 font-medium">Scan Status</th>
              <th className="px-4 py-3 text-gray-400 font-medium">Exposure</th>
              <th className="px-4 py-3 text-gray-400 font-medium">Links</th>
            </tr>
          </thead>
          <tbody>
            {assets.map((asset) => {
              const meta = statusMeta[asset.scan_status] ?? statusMeta.not_scanned
              const Icon = meta.icon
              return (
                <tr key={asset.id} className="border-b border-surface-700 hover:bg-surface-700/60">
                  <td className="px-4 py-2.5 font-mono text-xs text-gray-200 max-w-xs truncate">
                    {asset.asset_value}
                  </td>
                  <td className="px-4 py-2.5 text-xs text-gray-400">{asset.asset_type.replace(/_/g, ' ')}</td>
                  <td className="px-4 py-2.5 text-xs text-gray-300">{asset.scope_status.replace(/_/g, ' ')}</td>
                  <td className="px-4 py-2.5">
                    <span className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded border text-xs ${meta.cls}`}>
                      <Icon size={12} />
                      {meta.label}
                    </span>
                  </td>
                  <td className="px-4 py-2.5 font-mono text-xs text-gray-300">{asset.exposure_score}</td>
                  <td className="px-4 py-2.5 text-xs text-gray-400">
                    {asset.endpoint_count} ep · {asset.technology_count} tech
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
    </div>
  )
}

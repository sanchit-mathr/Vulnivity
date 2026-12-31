import { useState } from 'react'
import { ShieldAlert, X } from 'lucide-react'
import type { Asset } from '../../services/reconService'

interface PromoteAssetModalProps {
  asset: Asset
  onClose: () => void
  onConfirm: (payload: {
    scope_type: 'hostname' | 'domain' | 'ip_address'
    scope_value?: string
    notes?: string
  }) => Promise<void>
}

export default function PromoteAssetModal({ asset, onClose, onConfirm }: PromoteAssetModalProps) {
  const isIp = asset.asset_type === 'network_service'
  const defaultHost = asset.host || asset.asset_value
  const [scopeType, setScopeType] = useState<'hostname' | 'domain' | 'ip_address'>(
    isIp ? 'ip_address' : 'hostname',
  )
  const [domainValue, setDomainValue] = useState(defaultHost)
  const [notes, setNotes] = useState('')
  const [confirmed, setConfirmed] = useState(false)
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault()
    if (!confirmed) return
    setSubmitting(true)
    setError(null)
    try {
      await onConfirm({
        scope_type: scopeType,
        ...(scopeType === 'domain' && domainValue.trim() ? { scope_value: domainValue.trim() } : {}),
        ...(notes.trim() ? { notes: notes.trim() } : {}),
      })
      onClose()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Promotion failed.')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4" role="dialog" aria-modal="true" aria-labelledby="promote-title">
      <div className="card w-full max-w-lg space-y-4 border border-surface-600">
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-2">
            <ShieldAlert size={18} className="text-amber-400" />
            <h2 id="promote-title" className="text-base font-semibold text-white">Promote Candidate to Authorized Scope</h2>
          </div>
          <button type="button" onClick={onClose} className="text-gray-400 hover:text-white" aria-label="Close">
            <X size={18} />
          </button>
        </div>

        <div className="bg-surface-900 border border-surface-700 rounded p-3 text-xs space-y-1">
          <div><span className="text-gray-500">Asset:</span> <span className="font-mono text-gray-200">{asset.asset_value}</span></div>
          <div><span className="text-gray-500">Type:</span> <span className="text-gray-300">{asset.asset_type.replace(/_/g, ' ')}</span></div>
          <div><span className="text-gray-500">Source:</span> <span className="text-gray-300">{(asset.discovery_sources ?? [asset.discovery_source]).filter(Boolean).join(', ') || '—'}</span></div>
          {asset.resolved_ips && asset.resolved_ips.length > 0 && (
            <div><span className="text-gray-500">Resolved IPs:</span> <span className="font-mono text-gray-300">{asset.resolved_ips.join(', ')}</span></div>
          )}
        </div>

        <p className="text-xs text-gray-400">
          Promoting adds an explicit <span className="font-mono text-gray-200">ScopeEntry</span> and records an audit event.
          Historical <span className="font-mono text-gray-200">scope_snapshot</span> records stay immutable.
          If this assessment is <span className="text-gray-200">running</span>, newly authorized assets are probed and
          picked up at the next phase boundary; otherwise create a follow-up assessment to scan them.
        </p>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div className="space-y-1">
            <label htmlFor="scope-type-select" className="block text-xs text-gray-400">Scope Rule Type</label>
            <select
              id="scope-type-select"
              value={scopeType}
              onChange={(e) => setScopeType(e.target.value as 'hostname' | 'domain' | 'ip_address')}
              className="input w-full text-sm"
            >
              {isIp ? (
                <option value="ip_address">Exact IP address (least privilege)</option>
              ) : (
                <>
                  <option value="hostname">Exact hostname (least privilege — recommended)</option>
                  <option value="domain">Domain wildcard (includes child subdomains)</option>
                </>
              )}
            </select>
          </div>

          {scopeType === 'domain' && !isIp && (
            <div className="space-y-1">
              <label htmlFor="domain-scope-value" className="block text-xs text-gray-400">
                Parent Domain (must match or be a parent of {defaultHost})
              </label>
              <input
                id="domain-scope-value"
                type="text"
                value={domainValue}
                onChange={(e) => setDomainValue(e.target.value)}
                placeholder="example.com"
                className="input w-full text-sm font-mono"
              />
            </div>
          )}

          <div className="space-y-1">
            <label htmlFor="promotion-notes" className="block text-xs text-gray-400">Authorization Rationale (optional)</label>
            <textarea
              id="promotion-notes"
              rows={2}
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="e.g., Confirmed in engagement RoE addendum..."
              className="input w-full text-sm"
              maxLength={1000}
            />
          </div>

          <label className="flex items-start gap-2.5 text-xs text-gray-200 cursor-pointer select-none">
            <input
              type="checkbox"
              checked={confirmed}
              onChange={(e) => setConfirmed(e.target.checked)}
              className="mt-0.5 rounded border-surface-500"
            />
            <span>
              I confirm that I have explicit written authorization to include{' '}
              <span className="font-mono text-white">{asset.host || asset.asset_value}</span> in this assessment&apos;s scope.
            </span>
          </label>

          {error && <p role="alert" className="text-xs text-red-400">{error}</p>}

          <div className="flex justify-end gap-2 pt-2">
            <button type="button" onClick={onClose} className="btn-secondary text-sm">Cancel</button>
            <button
              type="submit"
              disabled={!confirmed || submitting}
              className="btn-primary text-sm disabled:opacity-50"
            >
              {submitting ? 'Promoting...' : 'Promote to Scope'}
            </button>
          </div>
        </form>
      </div>
    </div>
  )
}

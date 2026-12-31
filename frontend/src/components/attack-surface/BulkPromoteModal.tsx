import { useState } from 'react'
import { ShieldAlert, X } from 'lucide-react'
import type { Asset } from '../../services/reconService'

interface BulkPromoteModalProps {
  assets: Asset[]
  totalCandidates: number
  onClose: () => void
  onConfirm: (payload: { notes?: string }) => Promise<void>
}

export default function BulkPromoteModal({
  assets,
  totalCandidates,
  onClose,
  onConfirm,
}: BulkPromoteModalProps) {
  const [notes, setNotes] = useState('')
  const [confirmed, setConfirmed] = useState(false)
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const preview = assets.slice(0, 30)
  const remaining = assets.length - preview.length

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault()
    if (!confirmed) return
    setSubmitting(true)
    setError(null)
    try {
      await onConfirm({
        ...(notes.trim() ? { notes: notes.trim() } : {}),
      })
      onClose()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Bulk promotion failed.')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="bulk-promote-title"
    >
      <div className="card w-full max-w-lg space-y-4 border border-surface-600">
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-2">
            <ShieldAlert size={18} className="text-amber-400" />
            <h2 id="bulk-promote-title" className="text-base font-semibold text-white">
              Promote {assets.length} Candidate Asset{assets.length === 1 ? '' : 's'} to Scope
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="text-gray-400 hover:text-white"
            aria-label="Close"
          >
            <X size={18} />
          </button>
        </div>

        <div className="bg-surface-900 border border-surface-700 rounded p-3 text-xs space-y-1.5 max-h-40 overflow-y-auto">
          <div className="flex flex-wrap gap-1.5">
            {preview.map((a) => (
              <span
                key={a.id}
                className="font-mono text-[11px] px-1.5 py-0.5 rounded bg-surface-800 border border-surface-600 text-gray-200"
              >
                {a.asset_value}
              </span>
            ))}
            {remaining > 0 && (
              <span className="text-[11px] px-1.5 py-0.5 text-gray-400">
                +{remaining} more
              </span>
            )}
          </div>
          {totalCandidates > assets.length && (
            <p className="text-[11px] text-amber-300 pt-1">
              Showing {assets.length} of {totalCandidates} pending candidates (max 200 per bulk promotion).
            </p>
          )}
        </div>

        <div className="text-xs text-gray-400 space-y-1">
          <p>
            Adds an explicit least-privilege <span className="font-mono text-gray-200">ScopeEntry</span>{' '}
            (<span className="font-mono text-gray-200">hostname</span> or{' '}
            <span className="font-mono text-gray-200">ip_address</span>) and audit event for each selected asset.
            Historical <span className="font-mono text-gray-200">scope_snapshot</span> records remain immutable.
          </p>
          <p>
            If this assessment is <span className="text-gray-200">running</span>, newly authorized assets are probed
            and picked up at the next phase boundary (bounded by the profile&apos;s{' '}
            <span className="font-mono text-gray-200">max_secondary_assets</span> cap). Otherwise, create a follow-up
            assessment to scan them.
          </p>
          <p className="text-gray-500">
            Tip: To authorize an entire parent domain (<span className="font-mono">*.example.com</span>) with one rule,
            use single-asset <span className="text-gray-300">Promote</span> and select{' '}
            <span className="text-gray-300">Domain wildcard</span>.
          </p>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div className="space-y-1">
            <label htmlFor="bulk-promotion-notes" className="block text-xs text-gray-400">
              Authorization Rationale (optional)
            </label>
            <textarea
              id="bulk-promotion-notes"
              rows={2}
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="e.g., Approved bulk subdomain list from engagement RoE..."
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
              I confirm that I have explicit written authorization to include all{' '}
              <span className="font-semibold text-white">{assets.length}</span> selected candidate asset
              {assets.length === 1 ? '' : 's'} in this assessment&apos;s scope.
            </span>
          </label>

          {error && <p role="alert" className="text-xs text-red-400">{error}</p>}

          <div className="flex justify-end gap-2 pt-2">
            <button type="button" onClick={onClose} className="btn-secondary text-sm">
              Cancel
            </button>
            <button
              type="submit"
              disabled={!confirmed || submitting}
              className="btn-primary text-sm disabled:opacity-50"
            >
              {submitting ? 'Promoting...' : `Promote ${assets.length} Asset${assets.length === 1 ? '' : 's'}`}
            </button>
          </div>
        </form>
      </div>
    </div>
  )
}

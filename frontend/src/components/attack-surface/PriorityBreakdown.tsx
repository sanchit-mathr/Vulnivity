import type { PriorityReasonItem, PriorityTier } from '../../services/reconService'

const tierStyles: Record<PriorityTier, string> = {
  critical: 'bg-red-900/40 text-red-300 border-red-700/50',
  high: 'bg-orange-900/40 text-orange-300 border-orange-700/50',
  medium: 'bg-yellow-900/40 text-yellow-300 border-yellow-700/50',
  low: 'bg-surface-700 text-gray-300 border-surface-600',
}

export function PriorityBadge({ score, tier }: { score: number; tier: PriorityTier }) {
  const cls = tierStyles[tier] ?? tierStyles.low
  return (
    <span className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded border text-xs font-medium ${cls}`}>
      <span className="font-mono font-bold">{score}</span>
      <span className="capitalize">{tier}</span>
    </span>
  )
}

export function PriorityBreakdown({
  score,
  tier,
  reasons,
}: {
  score: number
  tier: PriorityTier
  reasons: PriorityReasonItem[] | null
}) {
  const barColor =
    tier === 'critical'
      ? 'bg-red-500'
      : tier === 'high'
        ? 'bg-orange-400'
        : tier === 'medium'
          ? 'bg-yellow-400'
          : 'bg-gray-500'

  return (
    <div className="space-y-2">
      <div className="flex items-center gap-3">
        <PriorityBadge score={score} tier={tier} />
        <div className="flex-1 h-2 bg-surface-700 rounded-full overflow-hidden max-w-xs">
          <div className={`h-full ${barColor} transition-all`} style={{ width: `${Math.max(0, Math.min(100, score))}%` }} />
        </div>
      </div>
      {reasons && reasons.length > 0 ? (
        <ul className="space-y-1 text-xs">
          {reasons.map((item, idx) => (
            <li key={`${item.factor}-${idx}`} className="flex items-center justify-between gap-4 max-w-lg text-gray-300">
              <span>{item.reason}</span>
              <span className={`font-mono font-semibold shrink-0 ${item.weight >= 0 ? 'text-amber-300' : 'text-emerald-300'}`}>
                {item.weight >= 0 ? `+${item.weight}` : item.weight}
              </span>
            </li>
          ))}
        </ul>
      ) : (
        <p className="text-xs text-gray-500">No priority factors recorded.</p>
      )}
    </div>
  )
}

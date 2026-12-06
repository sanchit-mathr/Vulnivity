import type { SeverityStats } from '../../types'

const SEVERITY_CONFIG: Array<{
  key: keyof SeverityStats
  label: string
  bar: string
  text: string
}> = [
  { key: 'critical',      label: 'Critical',      bar: 'bg-red-600',    text: 'text-red-400' },
  { key: 'high',          label: 'High',           bar: 'bg-orange-500', text: 'text-orange-400' },
  { key: 'medium',        label: 'Medium',         bar: 'bg-yellow-500', text: 'text-yellow-400' },
  { key: 'low',           label: 'Low',            bar: 'bg-blue-500',   text: 'text-blue-400' },
  { key: 'informational', label: 'Informational',  bar: 'bg-gray-500',   text: 'text-gray-400' },
]

interface Props {
  stats: SeverityStats
}

export default function SeverityChart({ stats }: Props) {
  const total = Object.values(stats).reduce((s, v) => s + v, 0)

  return (
    <div className="space-y-2">
      {SEVERITY_CONFIG.map(({ key, label, bar, text }) => {
        const count = stats[key] ?? 0
        const pct = total > 0 ? Math.round((count / total) * 100) : 0
        return (
          <div key={key}>
            <div className="flex justify-between text-xs mb-1">
              <span className={text}>{label}</span>
              <span className="text-gray-400">
                {count} <span className="text-gray-600">({pct}%)</span>
              </span>
            </div>
            <div className="h-2 bg-surface-700 rounded-full overflow-hidden">
              <div
                className={`h-full rounded-full transition-all duration-500 ${bar}`}
                style={{ width: `${pct}%` }}
              />
            </div>
          </div>
        )
      })}
    </div>
  )
}

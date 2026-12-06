import type { AssessmentStats } from '../../types'

const STATUS_CONFIG: Array<{
  key: keyof Omit<AssessmentStats, 'total'>
  label: string
  bar: string
  text: string
}> = [
  { key: 'running',   label: 'Running',   bar: 'bg-blue-500',   text: 'text-blue-400' },
  { key: 'completed', label: 'Completed', bar: 'bg-green-500',  text: 'text-green-400' },
  { key: 'failed',    label: 'Failed',    bar: 'bg-red-500',    text: 'text-red-400' },
  { key: 'pending',   label: 'Pending',   bar: 'bg-gray-500',   text: 'text-gray-400' },
]

interface Props {
  stats: AssessmentStats
}

export default function AssessmentStatusChart({ stats }: Props) {
  const total = stats.total || 1 // avoid division by zero

  return (
    <div className="space-y-2">
      {STATUS_CONFIG.map(({ key, label, bar, text }) => {
        const count = stats[key] ?? 0
        const pct = Math.round((count / total) * 100)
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

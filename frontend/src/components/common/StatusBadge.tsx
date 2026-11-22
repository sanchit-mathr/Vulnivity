

interface Props {
  status: string
  className?: string
}

const assessmentStyles: Record<string, string> = {
  pending: 'bg-gray-700 text-gray-300',
  running: 'bg-blue-900/50 text-blue-300 animate-pulse',
  paused: 'bg-yellow-900/50 text-yellow-300',
  completed: 'bg-green-900/50 text-green-300',
  failed: 'bg-red-900/50 text-red-300',
  canceled: 'bg-gray-700/50 text-gray-400',
  archived: 'bg-gray-800 text-gray-500',
}

const validationStyles: Record<string, string> = {
  potential: 'bg-gray-700 text-gray-300',
  under_investigation: 'bg-blue-900/50 text-blue-300',
  confirmed: 'bg-red-900/50 text-red-300',
  false_positive: 'bg-green-900/50 text-green-400',
  not_reproducible: 'bg-gray-700 text-gray-400',
  accepted_risk: 'bg-yellow-900/50 text-yellow-300',
}

const labels: Record<string, string> = {
  pending: 'Pending',
  running: 'Running',
  paused: 'Paused',
  completed: 'Completed',
  failed: 'Failed',
  canceled: 'Canceled',
  archived: 'Archived',
  potential: 'Potential',
  under_investigation: 'Under Investigation',
  confirmed: 'Confirmed',
  false_positive: 'False Positive',
  not_reproducible: 'Not Reproducible',
  accepted_risk: 'Accepted Risk',
}

export default function StatusBadge({ status, className = '' }: Props) {
  const style =
    assessmentStyles[status] ?? validationStyles[status] ?? 'bg-gray-700 text-gray-300'
  return (
    <span
      className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium ${style} ${className}`}
    >
      {labels[status] ?? status}
    </span>
  )
}

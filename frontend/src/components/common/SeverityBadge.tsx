import type { Severity } from '../../types'

interface Props {
  severity: Severity
  className?: string
}

const labels: Record<Severity, string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  informational: 'Info',
}

const styles: Record<Severity, string> = {
  critical: 'severity-critical',
  high: 'severity-high',
  medium: 'severity-medium',
  low: 'severity-low',
  informational: 'severity-informational',
}

export default function SeverityBadge({ severity, className = '' }: Props) {
  return (
    <span className={`severity-badge ${styles[severity]} ${className}`}>
      {labels[severity]}
    </span>
  )
}

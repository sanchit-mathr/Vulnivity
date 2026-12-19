import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  ClipboardList,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Clock,
  Plus,
  Wrench,
} from 'lucide-react'
import { assessmentService } from '../services/assessmentService'
import { findingService } from '../services/findingService'
import { api } from '../services/api'
import type { Assessment, AssessmentStats, Finding, SeverityStats, ToolStatus } from '../types'
import SeverityBadge from '../components/common/SeverityBadge'
import StatusBadge from '../components/common/StatusBadge'
import LoadingSpinner from '../components/common/LoadingSpinner'
import EmptyState from '../components/common/EmptyState'
import SeverityChart from '../components/charts/SeverityChart'
import AssessmentStatusChart from '../components/charts/AssessmentStatusChart'

function StatCard({
  label,
  value,
  icon: Icon,
  color,
}: {
  label: string
  value: number | undefined
  icon: React.ElementType
  color: string
}) {
  return (
    <div className="card flex items-center gap-4">
      <div className={`p-3 rounded-lg ${color}`}>
        <Icon size={20} className="text-white" />
      </div>
      <div>
        <p className="text-2xl font-bold text-white">{value ?? '—'}</p>
        <p className="text-sm text-gray-400">{label}</p>
      </div>
    </div>
  )
}

export default function Dashboard() {
  const [loading, setLoading] = useState(true)
  const [stats, setStats] = useState<AssessmentStats | null>(null)
  const [severityStats, setSeverityStats] = useState<SeverityStats | null>(null)
  const [recentAssessments, setRecentAssessments] = useState<Assessment[] | null>(null)
  const [recentFindings, setRecentFindings] = useState<Finding[] | null>(null)
  const [tools, setTools] = useState<ToolStatus[] | null>(null)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    async function load() {
      try {
        const [statsData, findingsStatsData, assessmentsData, findingsData, toolsData] =
          await Promise.allSettled([
            assessmentService.stats(),
            findingService.severityStats(),
            assessmentService.list({ limit: 5 }),
            findingService.list({ limit: 5 }),
            api.get<{ tools: ToolStatus[] }>('/tools/status'),
          ])

        if ([statsData, findingsStatsData, assessmentsData, findingsData, toolsData].every(item => item.status === 'rejected')) {
          setError('Dashboard data is unavailable. Check connection status and reload.')
          return
        }
        if (statsData.status === 'fulfilled') setStats(statsData.value)
        if (findingsStatsData.status === 'fulfilled') setSeverityStats(findingsStatsData.value)
        if (assessmentsData.status === 'fulfilled')
          setRecentAssessments(assessmentsData.value.items)
        if (findingsData.status === 'fulfilled') setRecentFindings(findingsData.value.items)
        if (toolsData.status === 'fulfilled') setTools(toolsData.value.tools)
      } catch {
        setError('Failed to load dashboard data. Is the backend running?')
      } finally {
        setLoading(false)
      }
    }
    load()
  }, [])

  if (loading) {
    return (
      <div className="flex items-center justify-center h-64">
        <LoadingSpinner size={32} />
      </div>
    )
  }

  if (error) {
    return (
      <div className="card border-red-700 bg-red-900/20 text-red-300 flex items-center gap-3">
        <AlertTriangle size={20} />
        <span>{error}</span>
      </div>
    )
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-semibold text-white">Dashboard</h1>
        <Link to="/assessments/new" className="btn-primary flex items-center gap-2 text-sm">
          <Plus size={16} />
          New Assessment
        </Link>
      </div>

      {/* Assessment stats */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard label="Total Assessments" value={stats?.total} icon={ClipboardList} color="bg-blue-700" />
        <StatCard label="Running" value={stats?.running} icon={Clock} color="bg-yellow-700" />
        <StatCard label="Completed" value={stats?.completed} icon={CheckCircle2} color="bg-green-700" />
        <StatCard label="Failed" value={stats?.failed} icon={XCircle} color="bg-red-700" />
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {severityStats && (
          <div className="card">
            <h2 className="text-sm font-semibold text-gray-300 mb-4">Findings by Severity</h2>
            <SeverityChart stats={severityStats} />
          </div>
        )}
        {stats && (
          <div className="card">
            <h2 className="text-sm font-semibold text-gray-300 mb-4">Assessments by Status</h2>
            <AssessmentStatusChart stats={stats} />
          </div>
        )}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Recent assessments */}
        <div className="card">
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-sm font-semibold text-gray-300">Recent Assessments</h2>
            <Link to="/assessments" className="text-xs text-accent hover:underline">
              View all
            </Link>
          </div>
          {recentAssessments === null ? <p className="text-sm text-red-300">Could not load this section.</p> : recentAssessments.length === 0 ? (
            <EmptyState
              icon={ClipboardList}
              title="No assessments yet"
              description="Create your first assessment to get started."
              action={
                <Link to="/assessments/new" className="btn-primary text-sm">
                  Create Assessment
                </Link>
              }
            />
          ) : (
            <div className="space-y-2">
              {recentAssessments.map((a) => (
                <Link
                  key={a.id}
                  to={`/assessments/${a.id}`}
                  className="flex items-center justify-between p-2 rounded hover:bg-surface-700 transition-colors"
                >
                  <div className="min-w-0">
                    <p className="text-sm font-medium text-gray-200 truncate">{a.name}</p>
                    <p className="text-xs text-gray-500 truncate">{a.target_url}</p>
                  </div>
                  <StatusBadge status={a.status} className="ml-2 flex-shrink-0" />
                </Link>
              ))}
            </div>
          )}
        </div>

        {/* Recent findings */}
        <div className="card">
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-sm font-semibold text-gray-300">Recent Findings</h2>
            <Link to="/findings" className="text-xs text-accent hover:underline">
              View all
            </Link>
          </div>
          {recentFindings === null ? <p className="text-sm text-red-300">Could not load this section.</p> : recentFindings.length === 0 ? (
            <EmptyState
              icon={AlertTriangle}
              title="No findings yet"
              description="Findings will appear here after assessments run."
            />
          ) : (
            <div className="space-y-2">
              {recentFindings.map((f) => (
                <div
                  key={f.id}
                  className="flex items-center justify-between p-2 rounded hover:bg-surface-700"
                >
                  <div className="min-w-0">
                    <p className="text-sm font-medium text-gray-200 truncate">{f.title}</p>
                    <p className="text-xs text-gray-500 truncate">
                      {f.affected_endpoint ?? f.affected_asset ?? '—'}
                    </p>
                  </div>
                  <SeverityBadge severity={f.severity} className="ml-2 flex-shrink-0" />
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Tool availability */}
      <div className="card">
        <div className="flex items-center gap-2 mb-3">
          <Wrench size={16} className="text-gray-400" />
          <h2 className="text-sm font-semibold text-gray-300">Tool Availability</h2>
        </div>
        {tools === null ? <p className="text-sm text-red-300">Could not load this section.</p> : tools.length === 0 ? (
          <p className="text-sm text-gray-500">Tool status unavailable.</p>
        ) : (
          <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-4 gap-3">
            {tools.map((tool) => (
              <div
                key={tool.name}
                className={`p-3 rounded-md border text-sm ${
                  tool.available
                    ? 'border-green-700 bg-green-900/20'
                    : 'border-surface-600 bg-surface-700'
                }`}
              >
                <div className="flex items-center gap-2 mb-1">
                  <span
                    className={`w-2 h-2 rounded-full flex-shrink-0 ${
                      tool.available ? 'bg-green-400' : 'bg-gray-500'
                    }`}
                  />
                  <span className="font-medium text-gray-200 truncate">{tool.name}</span>
                </div>
                {tool.available ? (
                  <p className="text-xs text-gray-500 truncate">{tool.version ?? 'Installed'}</p>
                ) : (
                  <p className="text-xs text-gray-500">{tool.error_code ?? tool.readiness?.installation.replace(/_/g, ' ') ?? 'Unavailable'}</p>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  )
}

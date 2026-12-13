import { apiDate } from '../services/api'
import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { Plus, ClipboardList, Search } from 'lucide-react'
import { assessmentService } from '../services/assessmentService'
import type { Assessment } from '../types'
import StatusBadge from '../components/common/StatusBadge'
import LoadingSpinner from '../components/common/LoadingSpinner'
import EmptyState from '../components/common/EmptyState'

export default function Assessments() {
  const [assessments, setAssessments] = useState<Assessment[]>([])
  const [total, setTotal] = useState(0)
  const [loading, setLoading] = useState(true)
  const [search, setSearch] = useState('')
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    let active = true
    async function load() {
      const rows: Assessment[] = []
      while (active) {
        const data = await assessmentService.list({ limit: 100, skip: rows.length })
        if (!active) return
        rows.push(...data.items)
        if (!data.items.length || rows.length >= data.total) break
      }
      setAssessments(rows)
      setTotal(rows.length)
    }
    load().catch(() => { if (active) setError('Failed to load assessments.') })
      .finally(() => { if (active) setLoading(false) })
    return () => { active = false }
  }, [])

  const filtered = assessments.filter(
    (a) =>
      a.name.toLowerCase().includes(search.toLowerCase()) ||
      a.target_url.toLowerCase().includes(search.toLowerCase()) ||
      a.organization.toLowerCase().includes(search.toLowerCase()),
  )

  return (
    <div className="space-y-5">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-semibold text-white">Assessments</h1>
          <p className="text-sm text-gray-500 mt-0.5">{total} total</p>
        </div>
        <Link to="/assessments/new" className="btn-primary flex items-center gap-2 text-sm">
          <Plus size={16} />
          New Assessment
        </Link>
      </div>

      <div className="relative">
        <Search size={16} className="absolute left-3 top-1/2 -translate-y-1/2 text-gray-500" />
        <input
          className="input pl-9"
          placeholder="Search by name, target, or organization…"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
      </div>

      {loading ? (
        <div className="flex justify-center py-16">
          <LoadingSpinner size={32} />
        </div>
      ) : error ? (
        <div className="card border-red-700 bg-red-900/20 text-red-300">{error}</div>
      ) : filtered.length === 0 ? (
        <EmptyState
          icon={ClipboardList}
          title={search ? 'No matching assessments' : 'No assessments yet'}
          description={
            search
              ? 'Try a different search term.'
              : 'Create your first security assessment to begin.'
          }
          action={
            !search ? (
              <Link to="/assessments/new" className="btn-primary text-sm">
                Create Assessment
              </Link>
            ) : undefined
          }
        />
      ) : (
        <div className="card p-0 overflow-hidden">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-surface-600 text-left">
                <th className="px-4 py-3 text-gray-400 font-medium">Name</th>
                <th className="px-4 py-3 text-gray-400 font-medium">Target</th>
                <th className="px-4 py-3 text-gray-400 font-medium">Organization</th>
                <th className="px-4 py-3 text-gray-400 font-medium">Profile</th>
                <th className="px-4 py-3 text-gray-400 font-medium">Status</th>
                <th className="px-4 py-3 text-gray-400 font-medium">Created</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((a) => (
                <tr
                  key={a.id}
                  className="border-b border-surface-700 hover:bg-surface-700 transition-colors"
                >
                  <td className="px-4 py-3">
                    <Link to={`/assessments/${a.id}`} className="text-accent hover:underline font-medium">
                      {a.name}
                    </Link>
                    <p className="text-xs text-gray-500">{a.assessment_code}</p>
                  </td>
                  <td className="px-4 py-3 text-gray-300 max-w-xs truncate">{a.target_url}</td>
                  <td className="px-4 py-3 text-gray-400">{a.organization}</td>
                  <td className="px-4 py-3 text-gray-400 capitalize">{a.scan_profile}</td>
                  <td className="px-4 py-3">
                    <StatusBadge status={a.status} />
                  </td>
                  <td className="px-4 py-3 text-gray-500">
                    {apiDate(a.created_at).toLocaleDateString()}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}

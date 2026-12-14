import { useEffect, useState } from 'react'
import { CheckCircle, XCircle, Info, Save } from 'lucide-react'
import { api } from '../services/api'
import type { ToolStatus } from '../types'
import LoadingSpinner from '../components/common/LoadingSpinner'

interface NucleiCategories {
  available_categories: string[]
  description: Record<string, string>
}

interface NucleiSelection {
  enabled_categories: string[]
}

interface NucleiMatches {
  matched_templates: string[]
  count: number
}

export default function Tools() {
  const [tools, setTools] = useState<ToolStatus[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  // Nuclei template state
  const [nucleiCategories, setNucleiCategories] = useState<NucleiCategories | null>(null)
  const [enabledCategories, setEnabledCategories] = useState<string[]>([])
  const [nucleiMatches, setNucleiMatches] = useState<NucleiMatches | null>(null)
  const [savingNuclei, setSavingNuclei] = useState(false)
  const [nucleiMsg, setNucleiMsg] = useState<string | null>(null)

  useEffect(() => {
    api
      .get<{ tools: ToolStatus[] }>('/tools/status')
      .then((data) => setTools(data.tools))
      .catch(() => setError('Failed to fetch tool status.'))
      .finally(() => setLoading(false))

    // Load Nuclei template categories and current selection
    Promise.all([
      api.get<NucleiCategories>('/tools/nuclei/templates'),
      api.get<NucleiSelection>('/tools/nuclei/templates/selection'),
      api.get<NucleiMatches>('/tools/nuclei/last-scan-matches'),
    ]).then(([cats, sel, matches]) => {
      setNucleiCategories(cats)
      setEnabledCategories(sel.enabled_categories)
      setNucleiMatches(matches)
    }).catch(() => {
      // Non-critical — tools page still works without nuclei prefs
    })
  }, [])

  function toggleCategory(cat: string) {
    setEnabledCategories(prev =>
      prev.includes(cat) ? prev.filter(c => c !== cat) : [...prev, cat]
    )
  }

  async function saveNucleiSelection() {
    setSavingNuclei(true)
    setNucleiMsg(null)
    try {
      await api.put<NucleiSelection>('/tools/nuclei/templates/selection', {
        enabled_categories: enabledCategories,
      })
      setNucleiMsg('Saved')
      setTimeout(() => setNucleiMsg(null), 2000)
    } catch {
      setNucleiMsg('Save failed')
    } finally {
      setSavingNuclei(false)
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-white">Tool Availability</h1>
        <p className="text-sm text-gray-500 mt-0.5">
          Availability does not confirm that a tool completed an assessment.
        </p>
      </div>

      {loading ? (
        <div className="flex justify-center py-16">
          <LoadingSpinner size={32} />
        </div>
      ) : error ? (
        <div className="card border-red-700 text-red-300">{error}</div>
      ) : !tools.length ? (
        <p role="status">Tool status unavailable.</p>
      ) : (
        <div className="space-y-3">
          {tools.map((tool) => (
            <div
              key={tool.name}
              className={`card flex items-start gap-4 ${tool.available ? '' : 'opacity-80'}`}
            >
              <div className="mt-0.5">
                {tool.readiness?.installation === 'installed' ? <Info size={20} /> : tool.available ? (
                  <CheckCircle size={20} className="text-green-400" />
                ) : (
                  <XCircle size={20} className="text-gray-500" />
                )}
              </div>
              <div className="flex-1">
                <div className="flex items-center gap-2">
                  <span className="font-medium text-gray-200">{tool.name}</span>
                  {tool.version && (
                    <span className="text-xs text-gray-500 font-mono">{tool.version}</span>
                  )}
                </div>
                {!tool.available && (!tool.readiness || tool.error) && (
                  <p className="text-sm text-gray-500 mt-0.5">
                    {tool.error_code && <code>{tool.error_code} — </code>}
                    {tool.error || 'No status details provided.'}
                  </p>
                )}
                {tool.platform_notes && (
                  <div className="flex items-start gap-1.5 mt-1.5 text-xs text-gray-500">
                    <Info size={12} className="flex-shrink-0 mt-0.5" />
                    {tool.platform_notes}
                  </div>
                )}
              </div>
              <div>
                <span
                  className={`text-xs px-2 py-0.5 rounded-full ${
                    tool.available
                      ? 'bg-green-900/40 text-green-300'
                      : 'bg-gray-700 text-gray-400'
                  }`}
                >
                  {tool.readiness ? tool.readiness.installation.replace(/_/g, ' ') :
                    tool.available ? 'Available' : 'Unavailable'}
                </span>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* 4c: Nuclei Template Category Selection */}
      {nucleiCategories && (
        <div className="card space-y-4">
          <div>
            <h2 className="text-base font-semibold text-white">Nuclei Template Categories</h2>
            <p className="text-sm text-gray-500 mt-0.5">
              Select which template categories to run during vulnerability assessment.
            </p>
          </div>

          <div className="space-y-2">
            {nucleiCategories.available_categories.map((cat) => (
              <label key={cat} className="flex items-start gap-3 cursor-pointer group">
                <input
                  type="checkbox"
                  className="mt-0.5 accent-accent"
                  checked={enabledCategories.includes(cat)}
                  onChange={() => toggleCategory(cat)}
                />
                <div>
                  <span className="text-sm font-medium text-gray-200 group-hover:text-white">{cat}</span>
                  {nucleiCategories.description[cat] && (
                    <p className="text-xs text-gray-500">{nucleiCategories.description[cat]}</p>
                  )}
                </div>
              </label>
            ))}
          </div>

          <div className="flex items-center gap-3">
            <button
              className="btn-primary text-sm flex items-center gap-1.5"
              onClick={saveNucleiSelection}
              disabled={savingNuclei}
            >
              <Save size={14} />
              {savingNuclei ? 'Saving…' : 'Save Selection'}
            </button>
            {nucleiMsg && (
              <span className="text-xs text-gray-400">{nucleiMsg}</span>
            )}
          </div>
        </div>
      )}

      {/* 4c: Last scan template matches */}
      {nucleiMatches && nucleiMatches.count > 0 && (
        <div className="card space-y-3">
          <h2 className="text-base font-semibold text-white">
            Last Scan — Matched Templates
            <span className="ml-2 text-sm font-normal text-gray-500">({nucleiMatches.count})</span>
          </h2>
          <div className="flex flex-wrap gap-2">
            {nucleiMatches.matched_templates.map((tmpl) => (
              <span
                key={tmpl}
                className="text-xs font-mono bg-surface-700 text-gray-300 px-2 py-1 rounded"
              >
                {tmpl}
              </span>
            ))}
          </div>
        </div>
      )}

      {nucleiMatches && nucleiMatches.count === 0 && (
        <div className="card">
          <p className="text-sm text-gray-500">No Nuclei template matches recorded yet. Run an assessment to populate this list.</p>
        </div>
      )}
    </div>
  )
}

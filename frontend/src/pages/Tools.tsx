import { useEffect, useState } from 'react'
import { CheckCircle, XCircle, Info } from 'lucide-react'
import { api } from '../services/api'
import type { ToolStatus } from '../types'
import LoadingSpinner from '../components/common/LoadingSpinner'

export default function Tools() {
  const [tools, setTools] = useState<ToolStatus[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    api
      .get<{ tools: ToolStatus[] }>('/tools/status')
      .then((data) => setTools(data.tools))
      .catch(() => setError('Failed to fetch tool status.'))
      .finally(() => setLoading(false))
  }, [])

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-semibold text-white">Tool Availability</h1>
        <p className="text-sm text-gray-500 mt-0.5">
          Status of external security tools. Missing tools disable related assessment modules.
        </p>
      </div>

      {loading ? (
        <div className="flex justify-center py-16">
          <LoadingSpinner size={32} />
        </div>
      ) : error ? (
        <div className="card border-red-700 text-red-300">{error}</div>
      ) : (
        <div className="space-y-3">
          {tools.map((tool) => (
            <div
              key={tool.name}
              className={`card flex items-start gap-4 ${
                tool.available ? '' : 'opacity-80'
              }`}
            >
              <div className="mt-0.5">
                {tool.available ? (
                  <CheckCircle size={20} className="text-green-400" />
                ) : (
                  <XCircle size={20} className="text-gray-500" />
                )}
              </div>
              <div className="flex-1">
                <div className="flex items-center gap-2">
                  <span className="font-medium text-gray-200">{tool.name}</span>
                  {tool.available && (
                    <span className="text-xs text-gray-500 font-mono">{tool.version}</span>
                  )}
                </div>
                {!tool.available && (
                  <p className="text-sm text-gray-500 mt-0.5">
                    {tool.error ?? 'Not installed'}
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
                  {tool.available ? 'Available' : 'Not installed'}
                </span>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}

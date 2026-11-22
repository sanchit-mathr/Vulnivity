import { useEffect, useState } from 'react'
import { Save, RotateCcw, AlertTriangle } from 'lucide-react'
import { api } from '../services/api'
import LoadingSpinner from '../components/common/LoadingSpinner'

interface SettingEntry {
  value: string
  description: string
  is_default: boolean
}

export default function Settings() {
  const [settings, setSettings] = useState<Record<string, SettingEntry>>({})
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState<string | null>(null)
  const [saved, setSaved] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [confirmReset, setConfirmReset] = useState(false)

  useEffect(() => {
    api
      .get<Record<string, SettingEntry>>('/settings')
      .then(setSettings)
      .finally(() => setLoading(false))
  }, [])

  async function saveSetting(key: string, value: string) {
    setSaving(key)
    try {
      await api.put(`/settings/${key}`, undefined)
      // The API expects value as a query param or body — use PUT with URLSearchParams approach
      await fetch(`/api/v1/settings/${key}?value=${encodeURIComponent(value)}`, {
        method: 'PUT',
      })
      setSaved(key)
      setTimeout(() => setSaved(null), 2000)
    } catch {
      setError(`Failed to save ${key}`)
    } finally {
      setSaving(null)
    }
  }

  async function restoreDefaults() {
    try {
      await api.post('/settings/restore-defaults')
      const updated = await api.get<Record<string, SettingEntry>>('/settings')
      setSettings(updated)
      setConfirmReset(false)
    } catch {
      setError('Failed to restore defaults.')
    }
  }

  if (loading) {
    return (
      <div className="flex justify-center py-16">
        <LoadingSpinner size={32} />
      </div>
    )
  }

  return (
    <div className="max-w-2xl space-y-5">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-semibold text-white">Settings</h1>
        <button
          className="btn-secondary flex items-center gap-2 text-sm"
          onClick={() => setConfirmReset(true)}
        >
          <RotateCcw size={14} />
          Restore Defaults
        </button>
      </div>

      {error && (
        <div className="flex items-center gap-2 p-3 bg-red-900/20 border border-red-700 rounded-md text-red-300 text-sm">
          <AlertTriangle size={16} />
          {error}
        </div>
      )}

      {confirmReset && (
        <div className="card border-yellow-700 bg-yellow-900/20">
          <p className="text-sm text-yellow-300 mb-3">
            This will reset all settings to their default values. Continue?
          </p>
          <div className="flex gap-2">
            <button className="btn-danger text-sm" onClick={restoreDefaults}>
              Yes, restore defaults
            </button>
            <button className="btn-secondary text-sm" onClick={() => setConfirmReset(false)}>
              Cancel
            </button>
          </div>
        </div>
      )}

      <div className="space-y-3">
        {Object.entries(settings).map(([key, entry]) => (
          <div key={key} className="card">
            <label className="label capitalize">{key.replace(/_/g, ' ')}</label>
            <p className="text-xs text-gray-500 mb-2">{entry.description}</p>
            <div className="flex gap-2">
              <input
                className="input"
                defaultValue={entry.value}
                id={`setting-${key}`}
              />
              <button
                className="btn-secondary flex-shrink-0 flex items-center gap-1.5 text-sm"
                onClick={() => {
                  const el = document.getElementById(`setting-${key}`) as HTMLInputElement
                  if (el) saveSetting(key, el.value)
                }}
                disabled={saving === key}
              >
                {saved === key ? (
                  <span className="text-green-400">Saved</span>
                ) : (
                  <>
                    <Save size={14} />
                    Save
                  </>
                )}
              </button>
            </div>
          </div>
        ))}
      </div>
    </div>
  )
}

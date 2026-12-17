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
  const [draftValues, setDraftValues] = useState<Record<string, string>>({})
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState<string | null>(null)
  const [saved, setSaved] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [confirmReset, setConfirmReset] = useState(false)

  useEffect(() => {
    api
      .get<Record<string, SettingEntry>>('/settings')
      .then((data) => {
        setSettings(data)
        setDraftValues(Object.fromEntries(Object.entries(data).map(([k, v]) => [k, v.value])))
      })
      .catch(() => setError("Could not load settings."))
      .finally(() => setLoading(false))
  }, [])

  async function saveSetting(key: string, value: string) {
    setSaving(key)
    try {
      setError(null)
      await api.put('/settings/' + key + '?value=' + encodeURIComponent(value))
      setSettings(prev => ({ ...prev, [key]: { ...prev[key], value, is_default: false } }))
      setDraftValues(prev => ({ ...prev, [key]: value }))
      setSaved(key)
      setTimeout(() => setSaved(null), 2000)
    } catch (err) {
      setError(err instanceof Error ? err.message : `Failed to save ${key}`)
    } finally {
      setSaving(null)
    }
  }

  async function restoreDefaults() {
    try {
      await api.post('/settings/restore-defaults')
      const updated = await api.get<Record<string, SettingEntry>>('/settings')
      setSettings(updated)
      setDraftValues(Object.fromEntries(Object.entries(updated).map(([k, v]) => [k, v.value])))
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
        {Object.entries(settings).map(([key, entry]) => {
          const currentValue = draftValues[key] ?? entry.value
          const dirty = currentValue !== entry.value
          return (
            <div key={key} className="card">
              <div className="flex items-center justify-between">
                <label className="label capitalize" htmlFor={`setting-${key}`}>
                  {key.replace(/_/g, ' ')}
                </label>
                {dirty && (
                  <span className="text-xs text-yellow-400">Unsaved changes</span>
                )}
              </div>
              <p className="text-xs text-gray-500 mb-2">{entry.description}</p>
              <div className="flex gap-2">
                <input
                  className="input"
                  value={currentValue}
                  onChange={(e) => setDraftValues(prev => ({ ...prev, [key]: e.target.value }))}
                  id={`setting-${key}`}
                />
                <button
                  className="btn-secondary flex-shrink-0 flex items-center gap-1.5 text-sm"
                  onClick={() => saveSetting(key, currentValue)}
                  disabled={saving === key || !dirty}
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
          )
        })}
      </div>
    </div>
  )
}

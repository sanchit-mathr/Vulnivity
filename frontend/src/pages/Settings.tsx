import { useEffect, useMemo, useState } from 'react'
import { Save, RotateCcw, AlertTriangle, CheckCircle2, KeyRound, Shield, LogOut } from 'lucide-react'
import { api, apiDate } from '../services/api'
import type { AuthSessionInfo, AuthStatus } from '../types'
import { applyTheme, normalizeTheme } from '../theme'
import LoadingSpinner from '../components/common/LoadingSpinner'

interface SelectOption {
  value: string
  label: string
}

interface SettingEntry {
  value: string
  description: string
  is_default: boolean
  type?: 'select' | 'number' | 'boolean' | 'text'
  category?: string
  label?: string
  options?: SelectOption[]
  min?: number
  max?: number
  unit?: string
  placeholder?: string
}

const FALLBACK_META: Record<string, Partial<SettingEntry>> = {
  app_theme: {
    type: 'select',
    category: 'Appearance',
    label: 'App Theme',
    options: [
      { value: 'dark', label: 'Dark' },
      { value: 'light', label: 'Light' },
    ],
  },
  default_scan_profile: {
    type: 'select',
    category: 'Scanning',
    label: 'Default Scan Profile',
    options: [
      { value: 'passive', label: 'Passive (low-impact, 5 req/s max)' },
      { value: 'standard', label: 'Standard (controlled active checks)' },
      { value: 'comprehensive', label: 'Comprehensive (expanded authorized scan)' },
    ],
  },
  request_rate_limit: {
    type: 'number',
    category: 'Scanning',
    label: 'Request Rate Limit',
    min: 1,
    max: 500,
    unit: 'req/s',
  },
  max_concurrent_jobs: {
    type: 'number',
    category: 'Scanning',
    label: 'Max Concurrent Jobs',
    min: 1,
    max: 100,
    unit: 'jobs',
  },
  max_scan_duration: {
    type: 'number',
    category: 'Scanning',
    label: 'Max Scan Duration',
    min: 0,
    max: 86400,
    unit: 'seconds',
  },
  report_organization: {
    type: 'text',
    category: 'Reporting',
    label: 'Report Organization',
    placeholder: 'e.g. Acme Security',
  },
  report_classification: {
    type: 'select',
    category: 'Reporting',
    label: 'Report Classification',
    options: [
      { value: 'CONFIDENTIAL', label: 'CONFIDENTIAL' },
      { value: 'RESTRICTED', label: 'RESTRICTED' },
      { value: 'INTERNAL', label: 'INTERNAL' },
      { value: 'PUBLIC', label: 'PUBLIC' },
    ],
  },
  log_retention_days: {
    type: 'number',
    category: 'Retention & Intelligence',
    label: 'Log Retention Days',
    min: 1,
    max: 3650,
    unit: 'days',
  },
  evidence_retention_days: {
    type: 'number',
    category: 'Retention & Intelligence',
    label: 'Evidence Retention Days',
    min: 1,
    max: 3650,
    unit: 'days',
  },
  cve_auto_update: {
    type: 'boolean',
    category: 'Retention & Intelligence',
    label: 'CVE Auto Update',
    options: [
      { value: 'true', label: 'Enabled' },
      { value: 'false', label: 'Disabled' },
    ],
  },
}

const CATEGORY_ORDER = ['Appearance', 'Scanning', 'Reporting', 'Retention & Intelligence', 'General']

function formatDurationHint(rawValue: string): string | null {
  if (!/^\d+$/.test(rawValue)) return null
  const seconds = Number(rawValue)
  if (seconds === 0) return 'Unlimited'
  const hours = Math.floor(seconds / 3600)
  const mins = Math.floor((seconds % 3600) / 60)
  const secs = seconds % 60
  const parts: string[] = []
  if (hours > 0) parts.push(`${hours}h`)
  if (mins > 0) parts.push(`${mins}m`)
  if (secs > 0 || parts.length === 0) parts.push(`${secs}s`)
  return parts.join(' ')
}

function getEffectiveMeta(key: string, entry: SettingEntry): SettingEntry {
  return {
    ...FALLBACK_META[key],
    ...entry,
    label: entry.label ?? FALLBACK_META[key]?.label ?? key.replace(/_/g, ' '),
    category: entry.category ?? FALLBACK_META[key]?.category ?? 'General',
    type: entry.type ?? FALLBACK_META[key]?.type ?? 'text',
    options: entry.options ?? FALLBACK_META[key]?.options,
  }
}

function validateSetting(key: string, rawValue: string, meta: SettingEntry): string | null {
  if (meta.type === 'number') {
    const trimmed = rawValue.trim()
    if (!/^\d+$/.test(trimmed)) {
      return `Please enter a whole number${meta.min !== undefined ? ` (${meta.min} or higher)` : ''}.`
    }
    const num = Number(trimmed)
    if (meta.min !== undefined && num < meta.min) {
      return `Value must be at least ${meta.min}.`
    }
    if (meta.max !== undefined && num > meta.max) {
      return `Value must be at most ${meta.max}.`
    }
  }
  if (key === 'report_classification' && !rawValue.trim()) {
    return 'Classification label cannot be empty.'
  }
  if (key.startsWith('report_') && rawValue.length > 255) {
    return 'Value must be 255 characters or fewer.'
  }
  return null
}

export default function Settings() {
  const [settings, setSettings] = useState<Record<string, SettingEntry>>({})
  const [draftValues, setDraftValues] = useState<Record<string, string>>({})
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({})
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState<string | null>(null)
  const [saved, setSaved] = useState<string | null>(null)
  const [banner, setBanner] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [confirmReset, setConfirmReset] = useState(false)
  const [restoring, setRestoring] = useState(false)
  const [session, setSession] = useState<AuthSessionInfo | null>(null)
  const [currentPassword, setCurrentPassword] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [pwBusy, setPwBusy] = useState(false)
  const [pwError, setPwError] = useState<string | null>(null)
  const [pwSuccess, setPwSuccess] = useState<string | null>(null)
  const [revokingAll, setRevokingAll] = useState(false)

  function loadAuthSession() {
    api
      .get<AuthStatus>('/auth/status')
      .then((res) => setSession(res.session))
      .catch(() => {})
  }

  async function handleChangePassword(e: React.FormEvent) {
    e.preventDefault()
    setPwError(null)
    setPwSuccess(null)
    if (newPassword.length < 8) {
      setPwError('New password must be at least 8 characters long.')
      return
    }
    if (newPassword !== confirmPassword) {
      setPwError('New passwords do not match.')
      return
    }
    setPwBusy(true)
    try {
      await api.post('/auth/change-password', {
        current_password: currentPassword,
        new_password: newPassword,
        confirm_password: confirmPassword,
      })
      setCurrentPassword('')
      setNewPassword('')
      setConfirmPassword('')
      setPwSuccess('Password updated. All other active sessions have been signed out.')
      loadAuthSession()
      window.dispatchEvent(new Event('vulnivity-auth-refresh'))
    } catch (err) {
      setPwError(err instanceof Error ? err.message : 'Failed to update password.')
    } finally {
      setPwBusy(false)
    }
  }

  async function handleRevokeAllSessions() {
    setRevokingAll(true)
    try {
      await api.post('/auth/logout-all')
      window.dispatchEvent(new Event('vulnivity-session-expired'))
    } catch (err) {
      setPwError(err instanceof Error ? err.message : 'Failed to revoke sessions.')
      setRevokingAll(false)
    }
  }

  useEffect(() => {
    loadAuthSession()
    api
      .get<Record<string, SettingEntry>>('/settings')
      .then((data) => {
        setSettings(data)
        setDraftValues(Object.fromEntries(Object.entries(data).map(([k, v]) => [k, v.value])))
        if (data.app_theme) {
          applyTheme(normalizeTheme(data.app_theme.value))
        }
      })
      .catch(() => setError('Could not load settings.'))
      .finally(() => setLoading(false))
  }, [])

  const groupedSettings = useMemo(() => {
    const groups = new Map<string, [string, SettingEntry][]>()
    for (const [key, rawEntry] of Object.entries(settings)) {
      const entry = getEffectiveMeta(key, rawEntry)
      const category = entry.category ?? 'General'
      const list = groups.get(category) ?? []
      list.push([key, entry])
      groups.set(category, list)
    }
    return Array.from(groups.entries()).sort(([a], [b]) => {
      const ai = CATEGORY_ORDER.indexOf(a)
      const bi = CATEGORY_ORDER.indexOf(b)
      return (ai === -1 ? 99 : ai) - (bi === -1 ? 99 : bi)
    })
  }, [settings])

  async function saveSetting(key: string, rawValue: string) {
    const entry = getEffectiveMeta(key, settings[key])
    const validationError = validateSetting(key, rawValue, entry)
    if (validationError) {
      setFieldErrors((prev) => ({ ...prev, [key]: validationError }))
      return
    }

    const value = entry.type === 'number' || entry.type === 'text' ? rawValue.trim() : rawValue
    setSaving(key)
    setFieldErrors((prev) => {
      const next = { ...prev }
      delete next[key]
      return next
    })
    setError(null)
    setBanner(null)

    try {
      const res = await api.put<{ key: string; value: string }>(
        '/settings/' + key + '?value=' + encodeURIComponent(value),
      )
      const savedValue = res?.value ?? value
      setSettings((prev) => ({
        ...prev,
        [key]: { ...prev[key], value: savedValue, is_default: false },
      }))
      setDraftValues((prev) => ({ ...prev, [key]: savedValue }))
      if (key === 'app_theme') {
        applyTheme(normalizeTheme(savedValue))
      }
      setSaved(key)
      setTimeout(() => setSaved((curr) => (curr === key ? null : curr)), 2000)
    } catch (err) {
      setError(err instanceof Error ? err.message : `Failed to save ${entry.label ?? key}`)
    } finally {
      setSaving(null)
    }
  }

  async function restoreDefaults() {
    setRestoring(true)
    setError(null)
    setBanner(null)
    try {
      await api.post('/settings/restore-defaults')
      const updated = await api.get<Record<string, SettingEntry>>('/settings')
      setSettings(updated)
      setDraftValues(Object.fromEntries(Object.entries(updated).map(([k, v]) => [k, v.value])))
      setFieldErrors({})
      if (updated.app_theme) {
        applyTheme(normalizeTheme(updated.app_theme.value))
      }
      setConfirmReset(false)
      setBanner('All settings restored to their default values.')
      setTimeout(() => setBanner(null), 3000)
    } catch {
      setError('Failed to restore defaults.')
    } finally {
      setRestoring(false)
    }
  }

  function renderControl(key: string, entry: SettingEntry, currentValue: string) {
    const updateDraft = (next: string) => {
      setDraftValues((prev) => ({ ...prev, [key]: next }))
      setFieldErrors((prev) => {
        if (!prev[key]) return prev
        const copy = { ...prev }
        delete copy[key]
        return copy
      })
    }

    if (entry.type === 'select' && entry.options) {
      const hasCurrent = entry.options.some((opt) => opt.value === currentValue)
      const options = hasCurrent
        ? entry.options
        : [...entry.options, { value: currentValue, label: `${currentValue} (custom)` }]

      return (
        <select
          id={`setting-${key}`}
          className="input"
          value={currentValue}
          onChange={(e) => updateDraft(e.target.value)}
        >
          {options.map((opt) => (
            <option key={opt.value} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </select>
      )
    }

    if (entry.type === 'boolean') {
      const enabled = currentValue.trim().toLowerCase() === 'true'
      return (
        <div className="flex flex-1 items-center gap-3">
          <button
            type="button"
            role="switch"
            aria-checked={enabled}
            aria-labelledby={`label-${key}`}
            id={`setting-${key}`}
            onClick={() => updateDraft(enabled ? 'false' : 'true')}
            className={`relative inline-flex h-6 w-11 flex-shrink-0 items-center rounded-full border transition-colors ${
              enabled
                ? 'bg-accent border-accent'
                : 'bg-surface-700 border-surface-500'
            }`}
          >
            <span
              className={`inline-block h-4 w-4 transform rounded-full bg-white shadow transition-transform ${
                enabled ? 'translate-x-6' : 'translate-x-1'
              }`}
            />
          </button>
          <span className="text-sm text-gray-300">
            {enabled ? 'Enabled' : 'Disabled'}
          </span>
        </div>
      )
    }

    if (entry.type === 'number') {
      const durationHint = key === 'max_scan_duration' ? formatDurationHint(currentValue) : null
      return (
        <div className="flex flex-1 items-center gap-2">
          <input
            id={`setting-${key}`}
            type="number"
            className="input"
            value={currentValue}
            min={entry.min}
            max={entry.max}
            step={1}
            onChange={(e) => updateDraft(e.target.value)}
          />
          {entry.unit && (
            <span className="flex-shrink-0 text-xs text-gray-400 whitespace-nowrap">
              {entry.unit}
            </span>
          )}
          {durationHint && (
            <span className="flex-shrink-0 text-xs text-gray-500 whitespace-nowrap">
              ({durationHint})
            </span>
          )}
        </div>
      )
    }

    return (
      <input
        id={`setting-${key}`}
        type="text"
        className="input"
        value={currentValue}
        placeholder={entry.placeholder}
        onChange={(e) => updateDraft(e.target.value)}
      />
    )
  }

  if (loading) {
    return (
      <div className="flex justify-center py-16">
        <LoadingSpinner size={32} />
      </div>
    )
  }

  return (
    <div className="max-w-2xl space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-semibold text-white">Settings</h1>
          <p className="text-xs text-gray-500 mt-0.5">
            Changes apply after clicking Save on each setting.
          </p>
        </div>
        <button
          className="btn-secondary flex items-center gap-2 text-sm"
          onClick={() => setConfirmReset(true)}
          disabled={restoring}
        >
          <RotateCcw size={14} />
          Restore Defaults
        </button>
      </div>

      {error && (
        <div className="flex items-center gap-2 p-3 bg-red-900/20 border border-red-700 rounded-md text-red-300 text-sm">
          <AlertTriangle size={16} className="flex-shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {banner && (
        <div className="flex items-center gap-2 p-3 bg-green-900/20 border border-green-700 rounded-md text-green-300 text-sm">
          <CheckCircle2 size={16} className="flex-shrink-0" />
          <span>{banner}</span>
        </div>
      )}

      {confirmReset && (
        <div className="card border-yellow-700 bg-yellow-900/20">
          <p className="text-sm text-yellow-300 mb-3">
            This will reset all settings to their default values. Continue?
          </p>
          <div className="flex gap-2">
            <button
              className="btn-danger text-sm"
              onClick={restoreDefaults}
              disabled={restoring}
            >
              {restoring ? 'Restoring…' : 'Yes, restore defaults'}
            </button>
            <button
              className="btn-secondary text-sm"
              onClick={() => setConfirmReset(false)}
              disabled={restoring}
            >
              Cancel
            </button>
          </div>
        </div>
      )}

      <div className="space-y-6">
        <section className="space-y-3">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-gray-400">
            Account & Session Security
          </h2>
          <div className="card space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Shield size={16} className="text-accent" />
                <span className="text-sm font-medium text-gray-200">Active Session</span>
                <span className="text-[11px] px-1.5 py-0.5 rounded border border-green-700/60 bg-green-900/30 text-green-300">
                  HttpOnly Cookie
                </span>
              </div>
              <button
                type="button"
                className="btn-secondary text-xs py-1 px-2.5 flex items-center gap-1.5"
                onClick={handleRevokeAllSessions}
                disabled={revokingAll}
              >
                <LogOut size={13} />
                {revokingAll ? 'Signing out…' : 'Sign out all sessions'}
              </button>
            </div>
            {session ? (
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 text-xs text-gray-400">
                <div>
                  <span className="block text-gray-500">Session ID</span>
                  <code className="text-gray-300">{session.session_id.slice(0, 14)}</code>
                </div>
                <div>
                  <span className="block text-gray-500">Signed in</span>
                  <span className="text-gray-300">{apiDate(session.issued_at).toLocaleString()}</span>
                </div>
                <div>
                  <span className="block text-gray-500">Expires at</span>
                  <span className="text-gray-300">{apiDate(session.expires_at).toLocaleString()}</span>
                </div>
              </div>
            ) : (
              <p className="text-xs text-gray-500">Session metadata unavailable.</p>
            )}
          </div>

          <form onSubmit={handleChangePassword} className="card space-y-3">
            <div className="flex items-center gap-2">
              <KeyRound size={16} className="text-accent" />
              <span className="text-sm font-medium text-gray-200">Change Admin Password</span>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
              <input
                type="password"
                className="input text-sm"
                placeholder="Current password"
                autoComplete="current-password"
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                required
              />
              <input
                type="password"
                className="input text-sm"
                placeholder="New password (min 8 chars)"
                autoComplete="new-password"
                minLength={8}
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                required
              />
              <input
                type="password"
                className="input text-sm"
                placeholder="Confirm new password"
                autoComplete="new-password"
                minLength={8}
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                required
              />
            </div>
            {pwError && <p role="alert" className="text-xs text-red-400">{pwError}</p>}
            {pwSuccess && <p role="status" className="text-xs text-green-400">{pwSuccess}</p>}
            <div>
              <button type="submit" className="btn-primary text-sm py-1.5 px-3" disabled={pwBusy}>
                {pwBusy ? 'Updating password…' : 'Update Password'}
              </button>
            </div>
          </form>
        </section>

        {groupedSettings.map(([category, items]) => (
          <section key={category} className="space-y-3">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-gray-400">
              {category}
            </h2>
            {items.map(([key, entry]) => {
              const currentValue = draftValues[key] ?? entry.value
              const dirty = currentValue !== entry.value
              const fieldError = fieldErrors[key]
              return (
                <div key={key} className="card">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <label
                        id={`label-${key}`}
                        className="label mb-0"
                        htmlFor={`setting-${key}`}
                      >
                        {entry.label ?? key.replace(/_/g, ' ')}
                      </label>
                      <span
                        className={`text-[11px] px-1.5 py-0.5 rounded border ${
                          entry.is_default
                            ? 'border-surface-600 text-gray-500'
                            : 'border-accent/40 bg-accent/10 text-accent'
                        }`}
                      >
                        {entry.is_default ? 'Default' : 'Custom'}
                      </span>
                    </div>
                    {dirty && (
                      <span className="text-xs text-yellow-400">Unsaved changes</span>
                    )}
                  </div>
                  <p className="text-xs text-gray-500 mt-1 mb-2.5">{entry.description}</p>
                  <div className="flex items-center gap-2">
                    {renderControl(key, entry, currentValue)}
                    <button
                      type="button"
                      className="btn-secondary flex-shrink-0 flex items-center gap-1.5 text-sm"
                      onClick={() => saveSetting(key, currentValue)}
                      disabled={saving === key || !dirty}
                    >
                      {saved === key ? (
                        <span className="text-green-400 flex items-center gap-1">
                          <CheckCircle2 size={14} />
                          Saved
                        </span>
                      ) : saving === key ? (
                        <span>Saving…</span>
                      ) : (
                        <>
                          <Save size={14} />
                          Save
                        </>
                      )}
                    </button>
                  </div>
                  {fieldError && (
                    <p className="text-xs text-red-400 mt-2">{fieldError}</p>
                  )}
                </div>
              )
            })}
          </section>
        ))}
      </div>
    </div>
  )
}

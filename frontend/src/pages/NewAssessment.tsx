import { useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { AlertTriangle, Plus, Trash2 } from 'lucide-react'
import { api } from '../services/api'
import { assessmentService } from '../services/assessmentService'
import type { AssessmentCreate, ScanProfile, ScopeEntryCreate } from '../types'

const SCAN_PROFILES: { value: ScanProfile; label: string; description: string }[] = [
  {
    value: 'passive',
    label: 'Passive',
    description: 'Low-impact discovery (5 RPS max, crawl depth 2, up to 100 URLs). Passive checks, ZAP passive scan, and safe Nuclei tags only; no Nmap port scan or active probing.',
  },
  {
    value: 'standard',
    label: 'Standard',
    description: 'Controlled assessment (10 RPS, crawl depth 3, up to 300 URLs). Includes Nmap service discovery, configuration checks, ZAP passive/active scan, approved Nuclei tags, and CVE matching.',
  },
  {
    value: 'comprehensive',
    label: 'Comprehensive',
    description: 'Expanded authorized assessment (10 RPS, crawl depth 4, up to 500 URLs). Runs full discovery, Nmap, ZAP passive/active scan, expanded Nuclei checks, TLS inspection, and CVE intelligence.',
  },
]

export default function NewAssessment() {
  const navigate = useNavigate()
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const [form, setForm] = useState<AssessmentCreate>({
    name: '',
    organization: '',
    target_url: '',
    environment: 'other',
    description: '',
    scan_profile: 'passive',
    authorization_confirmed: false,
    owasp_standards: ['OWASP Top 10:2025'],
    scope_entries: [],
  })

  const [newScope, setNewScope] = useState<ScopeEntryCreate>({
    scope_type: 'hostname',
    scope_value: '',
    is_allowed: true,
    description: '',
  })

  const profileChosen = useRef(false)
  const inFlight = useRef(false)
  useEffect(() => {
    let active = true
    api.get<Record<string, { value: string }>>('/settings').then(settings => {
      const profile = SCAN_PROFILES.find(p => p.value === settings.default_scan_profile?.value)
      if (active && profile && !profileChosen.current)
        setForm(prev => ({ ...prev, scan_profile: profile.value, authorization_confirmed: false }))
    }).catch(() => { if (active) setError('Could not load the default profile. Review the selection.') })
    return () => { active = false }
  }, [])

  function set<K extends keyof AssessmentCreate>(key: K, value: AssessmentCreate[K]) {
    if (key === 'scan_profile') profileChosen.current = true
    setForm(prev => ({ ...prev, authorization_confirmed: false, [key]: value }))
  }

  function addScope() {
    if (!newScope.scope_value.trim()) return
    setForm((prev) => ({
      ...prev,
      authorization_confirmed: false,
      scope_entries: [...(prev.scope_entries ?? []), { ...newScope, is_allowed: newScope.scope_type !== 'exclusion', scope_value: newScope.scope_value.trim() }],
    }))
    setNewScope({ scope_type: 'hostname', scope_value: '', is_allowed: true, description: '' })
  }

  function removeScope(index: number) {
    setForm((prev) => ({
      ...prev,
      authorization_confirmed: false,
      scope_entries: (prev.scope_entries ?? []).filter((_, i) => i !== index),
    }))
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault()
    setError(null)

    if (!form.name.trim()) return setError('Assessment name is required.')
    if (!form.organization.trim()) return setError('Organization is required.')
    if (!form.target_url.trim()) return setError('Target URL is required.')
    if (!form.target_url.startsWith('http://') && !form.target_url.startsWith('https://'))
      return setError('Target URL must start with http:// or https://')

    if (newScope.scope_value.trim()) return setError('Add or clear the unfinished scope entry.')
    if (inFlight.current) return
    inFlight.current = true
    setSubmitting(true)
    try {
      const created = await assessmentService.create(form)
      navigate(`/assessments/${created.id}`)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create assessment.')
    } finally {
      inFlight.current = false
      setSubmitting(false)
    }
  }

  return (
    <div className="max-w-2xl">
      <h1 className="text-xl font-semibold text-white mb-1">New Assessment</h1>
      <p className="text-sm text-gray-500 mb-6">
        Fill in the target details and confirm authorization before creating the assessment.
      </p>

      <form onSubmit={handleSubmit} className="space-y-6">
        {/* Basic info */}
        <section className="card space-y-4">
          <h2 className="text-sm font-semibold text-gray-300 uppercase tracking-wide">
            1. Target information
          </h2>

          <div>
            <label className="label">Assessment Name *</label>
            <input
              className="input"
              placeholder="e.g. Q4 Web App Assessment"
              value={form.name}
              onChange={(e) => set('name', e.target.value)}
            />
          </div>

          <div>
            <label className="label">Organization *</label>
            <input
              className="input"
              placeholder="e.g. Acme Corp"
              value={form.organization}
              onChange={(e) => set('organization', e.target.value)}
            />
          </div>

          <div>
            <label className="label">Target URL *</label>
            <input
              className="input"
              placeholder="https://example.com"
              value={form.target_url}
              onChange={(e) => set('target_url', e.target.value)}
            />
          </div>

          <div>
            <label className="label">Description</label>
            <textarea
              className="input resize-none"
              rows={3}
              placeholder="Purpose of this assessment…"
              value={form.description ?? ''}
              onChange={(e) => set('description', e.target.value)}
            />
          </div>
        </section>

        {/* Scope */}
        <section className="card space-y-3">
          <h2 className="text-sm font-semibold text-gray-300 uppercase tracking-wide">
            2. Authorized scope
          </h2>
          <p className="text-xs text-gray-500">
            The primary host is included exactly. Domain entries include all subdomains.
            Path prefixes apply across included hosts. Exclude a hostname or a path beginning with /.
          </p>

          {/* Add scope entry */}
          <div className="flex gap-2">
            <select aria-label="Scope type"
              className="input w-36 flex-shrink-0"
              value={newScope.scope_type}
              onChange={(e) => setNewScope((s) => ({ ...s, scope_type: e.target.value }))}
            >
              <option value="domain">Domain</option>
              <option value="hostname">Hostname</option>
              <option value="ip_address">IP Address</option>
              <option value="cidr">CIDR</option>
              <option value="url_path">URL Path</option>
              <option value="exclusion">Exclusion</option>
            </select>
            <input
              className="input flex-1"
              placeholder="e.g. example.com"
              value={newScope.scope_value}
              onChange={(e) => setNewScope((s) => ({ ...s, scope_value: e.target.value }))}
              onKeyDown={(e) => e.key === 'Enter' && (e.preventDefault(), addScope())}
            />
            <button type="button" aria-label="Add scope entry" onClick={addScope} className="btn-secondary flex-shrink-0">
              <Plus size={16} />
            </button>
          </div>

          {/* Scope list */}
          {(form.scope_entries ?? []).length > 0 && (
            <div className="space-y-1">
              {(form.scope_entries ?? []).map((entry, i) => (
                <div
                  key={i}
                  className="flex items-center justify-between p-2 bg-surface-700 rounded text-sm"
                >
                  <span
                    className={`text-xs px-1.5 py-0.5 rounded mr-2 ${
                      entry.scope_type === 'exclusion'
                        ? 'bg-red-900/40 text-red-300'
                        : 'bg-green-900/40 text-green-300'
                    }`}
                  >
                    {entry.scope_type}
                  </span>
                  <span className="flex-1 text-gray-300 font-mono text-xs">{entry.scope_value}</span>
                  <button
                    type="button"
                    onClick={() => removeScope(i)}
                    className="text-gray-600 hover:text-red-400 transition-colors ml-2"
                  >
                    <Trash2 size={14} />
                  </button>
                </div>
              ))}
            </div>
          )}
        </section>

        {/* Scan profile */}
        <section className="card space-y-3">
          <h2 className="text-sm font-semibold text-gray-300 uppercase tracking-wide">
            3. Assessment profile
          </h2>
          {SCAN_PROFILES.map((profile) => (
            <label
              key={profile.value}
              className={`flex items-start gap-3 p-3 rounded-md border cursor-pointer transition-colors ${
                form.scan_profile === profile.value
                  ? 'border-accent bg-accent/5'
                  : 'border-surface-600 hover:border-surface-500'
              }`}
            >
              <input
                type="radio"
                name="scan_profile"
                value={profile.value}
                checked={form.scan_profile === profile.value}
                onChange={() => set('scan_profile', profile.value)}
                className="mt-0.5 accent-blue-500"
              />
              <div>
                <p className="text-sm font-medium text-gray-200">{profile.label}</p>
                <p className="text-xs text-gray-500 mt-0.5">{profile.description}</p>
              </div>
            </label>
          ))}
          {form.scan_profile !== 'passive' && (
            <div className="flex items-start gap-2 p-3 bg-yellow-900/20 border border-yellow-700 rounded-md text-yellow-300 text-xs">
              <AlertTriangle size={14} className="flex-shrink-0 mt-0.5" />
              <span>
                This profile sends active test requests to the target. Only use it on systems you
                are explicitly authorized to test.
              </span>
            </div>
          )}
        </section>

        <section className="card space-y-2 text-sm break-words">
          <h2 className="font-semibold text-gray-200">4. Review before saving</h2>
          <p>{form.name || 'Untitled assessment'} · {form.scan_profile}</p>
          <p>Primary target · {form.target_url || 'Enter a URL'}</p>
          {form.scope_entries?.map((item, i) => (
            <p key={i} className={item.is_allowed ? 'text-green-300' : 'text-red-300'}>
              {item.is_allowed ? 'Include' : 'Exclude'} · {item.scope_type} · {item.scope_value}
            </p>
          ))}
          <p className="text-xs text-gray-400">
            Execution follows the selected profile limits and scope boundaries. Saving does not start any activity.
          </p>
        </section>
        {/* Authorization */}
        <section className="card">
          <div className="flex items-start gap-3 p-3 bg-surface-700 rounded-md border border-surface-500">
            <input
              type="checkbox"
              id="auth_confirm"
              checked={form.authorization_confirmed}
              onChange={(e) => set('authorization_confirmed', e.target.checked)}
              className="mt-0.5 accent-blue-500 w-4 h-4 flex-shrink-0"
            />
            <label htmlFor="auth_confirm" className="text-sm text-gray-300 cursor-pointer">
              I confirm that I am authorized to perform security testing against the target system
              and scope defined above. This confirmation does not replace written authorization
              from the asset owner.
            </label>
          </div>
          {!form.authorization_confirmed && (
            <p className="text-xs text-yellow-400 mt-2">
              Scanning will be blocked until authorization is confirmed.
            </p>
          )}
        </section>

        {error && (
          <div className="flex items-center gap-2 p-3 bg-red-900/20 border border-red-700 rounded-md text-red-300 text-sm">
            <AlertTriangle size={16} />
            {error}
          </div>
        )}

        <div className="flex gap-3">
          <button type="submit" className="btn-primary" disabled={submitting}>
            {submitting ? 'Creating…' : 'Create Assessment'}
          </button>
          <button
            type="button"
            className="btn-secondary"
            onClick={() => navigate('/assessments')}
          >
            Cancel
          </button>
        </div>
      </form>
    </div>
  )
}

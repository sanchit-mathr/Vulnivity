import { useState, useEffect } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { AlertTriangle } from 'lucide-react'
import { findingService } from '../services/findingService'
import { assessmentService } from '../services/assessmentService'
import type { Severity, Assessment } from '../types'

const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'informational']

const CVSS_VERSIONS = ['4.0', '3.1', '3.0', '2.0']

export default function NewFinding() {
  const navigate = useNavigate()
  const [searchParams] = useSearchParams()
  const prefilledAssessmentId = searchParams.get('assessment_id') ?? ''

  const [assessments, setAssessments] = useState<Assessment[]>([])
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const [form, setForm] = useState({
    assessment_id: prefilledAssessmentId,
    title: '',
    description: '',
    vulnerability_type: '',
    severity: 'medium' as Severity,
    confidence: 'medium',
    affected_endpoint: '',
    affected_parameter: '',
    business_impact: '',
    technical_impact: '',
    remediation_guidance: '',
    owasp_mappings: '',
    cwe_ids: '',
    cvss_version: '',
    cvss_score: '',
    cvss_vector: '',
  })

  useEffect(() => {
    assessmentService.list({ limit: 100 }).then(d => setAssessments(d.items)).catch(() => {})
  }, [])

  function set(k: string, v: string) { setForm(p => ({ ...p, [k]: v })) }

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    if (!form.assessment_id) return setError('Select an assessment')
    if (!form.title.trim()) return setError('Title is required')
    setError(null)
    setSubmitting(true)
    try {
      const payload = {
        assessment_id: form.assessment_id,
        title: form.title.trim(),
        description: form.description || undefined,
        vulnerability_type: form.vulnerability_type || undefined,
        severity: form.severity,
        confidence: form.confidence || undefined,
        affected_endpoint: form.affected_endpoint || undefined,
        affected_parameter: form.affected_parameter || undefined,
        business_impact: form.business_impact || undefined,
        technical_impact: form.technical_impact || undefined,
        remediation_guidance: form.remediation_guidance || undefined,
        owasp_mappings: form.owasp_mappings ? form.owasp_mappings.split(',').map(s => s.trim()).filter(Boolean) : undefined,
        cwe_ids: form.cwe_ids ? form.cwe_ids.split(',').map(s => s.trim()).filter(Boolean) : undefined,
        cvss_version: form.cvss_version || undefined,
        cvss_score: form.cvss_score ? parseFloat(form.cvss_score) : undefined,
        cvss_vector: form.cvss_vector || undefined,
        discovered_by: 'manual',
      }
      const created = await findingService.create(payload)
      navigate(`/findings/${created.id}`)
    } catch (err: unknown) {
      const msg = (err && typeof err === 'object' && 'detail' in err && typeof err.detail === 'string')
        ? err.detail
        : 'Failed to create finding'
      setError(msg)
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="max-w-2xl">
      <h1 className="text-xl font-semibold text-white mb-1">Manual Finding</h1>
      <p className="text-sm text-gray-500 mb-6">Record a vulnerability discovered through manual testing.</p>

      <form onSubmit={submit} className="space-y-5">
        <div className="card space-y-4">
          <h2 className="text-sm font-semibold text-gray-300 uppercase tracking-wide">Basic Information</h2>

          <div>
            <label className="label">Assessment *</label>
            <select className="input" value={form.assessment_id} onChange={e => set('assessment_id', e.target.value)}>
              <option value="">Select assessment…</option>
              {assessments.map(a => (
                <option key={a.id} value={a.id}>{a.name} ({a.assessment_code})</option>
              ))}
            </select>
          </div>

          <div>
            <label className="label">Title *</label>
            <input className="input" placeholder="e.g. Reflected XSS in search parameter" value={form.title} onChange={e => set('title', e.target.value)} />
          </div>

          <div className="grid grid-cols-2 gap-4">
            <div>
              <label className="label">Severity</label>
              <select className="input" value={form.severity} onChange={e => set('severity', e.target.value)}>
                {SEVERITIES.map(s => <option key={s} value={s}>{s.charAt(0).toUpperCase() + s.slice(1)}</option>)}
              </select>
            </div>
            <div>
              <label className="label">Confidence</label>
              <select className="input" value={form.confidence} onChange={e => set('confidence', e.target.value)}>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
            </div>
          </div>

          <div>
            <label className="label">Vulnerability Type</label>
            <input className="input" placeholder="e.g. Cross-Site Scripting (XSS)" value={form.vulnerability_type} onChange={e => set('vulnerability_type', e.target.value)} />
          </div>

          <div>
            <label className="label">Description</label>
            <textarea className="input resize-none" rows={4} placeholder="Describe the vulnerability and where it occurs…" value={form.description} onChange={e => set('description', e.target.value)} />
          </div>
        </div>

        <div className="card space-y-4">
          <h2 className="text-sm font-semibold text-gray-300 uppercase tracking-wide">Location</h2>
          <div>
            <label className="label">Affected Endpoint</label>
            <input className="input font-mono text-sm" placeholder="https://example.com/search" value={form.affected_endpoint} onChange={e => set('affected_endpoint', e.target.value)} />
          </div>
          <div>
            <label className="label">Affected Parameter</label>
            <input className="input font-mono text-sm" placeholder="e.g. q" value={form.affected_parameter} onChange={e => set('affected_parameter', e.target.value)} />
          </div>
        </div>

        <div className="card space-y-4">
          <h2 className="text-sm font-semibold text-gray-300 uppercase tracking-wide">Impact & Remediation</h2>
          <div>
            <label className="label">Technical Impact</label>
            <textarea className="input resize-none" rows={2} value={form.technical_impact} onChange={e => set('technical_impact', e.target.value)} />
          </div>
          <div>
            <label className="label">Business Impact</label>
            <textarea className="input resize-none" rows={2} value={form.business_impact} onChange={e => set('business_impact', e.target.value)} />
          </div>
          <div>
            <label className="label">Remediation Guidance</label>
            <textarea className="input resize-none" rows={3} value={form.remediation_guidance} onChange={e => set('remediation_guidance', e.target.value)} />
          </div>
        </div>

        <div className="card space-y-4">
          <h2 className="text-sm font-semibold text-gray-300 uppercase tracking-wide">References</h2>
          <div>
            <label className="label">OWASP Mappings (comma-separated)</label>
            <input className="input text-sm" placeholder="A01:2025, A05:2025" value={form.owasp_mappings} onChange={e => set('owasp_mappings', e.target.value)} />
          </div>
          <div>
            <label className="label">CWE IDs (comma-separated)</label>
            <input className="input text-sm" placeholder="CWE-79, CWE-116" value={form.cwe_ids} onChange={e => set('cwe_ids', e.target.value)} />
          </div>
        </div>

        <div className="card space-y-4">
          <h2 className="text-sm font-semibold text-gray-300 uppercase tracking-wide">CVSS Score</h2>
          <div className="grid grid-cols-3 gap-4">
            <div>
              <label className="label">CVSS Version</label>
              <select className="input text-sm" value={form.cvss_version} onChange={e => set('cvss_version', e.target.value)}>
                <option value="">— none —</option>
                {CVSS_VERSIONS.map(v => <option key={v} value={v}>{v}</option>)}
              </select>
            </div>
            <div>
              <label className="label">CVSS Score (0–10)</label>
              <input
                className="input text-sm"
                type="number"
                min="0"
                max="10"
                step="0.1"
                placeholder="e.g. 7.5"
                value={form.cvss_score}
                onChange={e => set('cvss_score', e.target.value)}
              />
            </div>
            <div>
              <label className="label">CVSS Vector</label>
              <input
                className="input text-sm font-mono"
                placeholder="CVSS:4.0/AV:N/..."
                value={form.cvss_vector}
                onChange={e => set('cvss_vector', e.target.value)}
              />
            </div>
          </div>
        </div>

        {error && (
          <div className="flex items-center gap-2 p-3 bg-red-900/20 border border-red-700 rounded text-red-300 text-sm">
            <AlertTriangle size={15} /> {error}
          </div>
        )}

        <div className="flex gap-3">
          <button type="submit" className="btn-primary" disabled={submitting}>
            {submitting ? 'Creating…' : 'Create Finding'}
          </button>
          <button type="button" className="btn-secondary" onClick={() => navigate(-1)}>Cancel</button>
        </div>
      </form>
    </div>
  )
}

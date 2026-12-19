import { useEffect, useState } from 'react'
import { useParams, Link } from 'react-router-dom'
import { Save, ArrowLeft } from 'lucide-react'
import { api, apiDate } from '../services/api'
import { findingService } from '../services/findingService'
import type { Finding, ValidationStatus, RemediationStatus, RetestStatus } from '../types'
import EvidencePanel from '../components/EvidencePanel'
import SeverityBadge from '../components/common/SeverityBadge'
import LoadingSpinner from '../components/common/LoadingSpinner'

type ReviewEntry = { id: string; timestamp: string; message: string }

function ReviewHistory({ finding }: { finding: Finding }) {
  const [history, setHistory] = useState<{ items: ReviewEntry[]; has_more: boolean } | null>(null)
  const [revision, setRevision] = useState(0)
  const [failed, setFailed] = useState(false)
  const [skip, setSkip] = useState(0)
  useEffect(() => {
    let active = true
    setFailed(false)
    setHistory(null)
    const params = new URLSearchParams({ finding_id: finding.id, skip: String(skip), limit: '10' })
    api.get<{ items: ReviewEntry[]; has_more: boolean }>(
      '/assessments/' + finding.assessment_id + '/activity?' + params,
    ).then(page => { if (active) setHistory(page) }).catch(() => { if (active) setFailed(true) })
    return () => { active = false }
  }, [finding, revision, skip])
  return <section className="card space-y-2">
    <div className="flex justify-between">
      <h2 className="text-sm font-semibold text-gray-300 uppercase">Review history</h2>
      <button className="text-sm text-accent" onClick={() => { setSkip(0); setRevision(n => n + 1) }}>Refresh</button>
    </div>
    {failed ? <p role="alert">Review history unavailable.</p> : !history ? <p>Loading history…</p>
      : !history.items.length ? <p>No linked review events on this page. Earlier edits may lack a finding reference.</p>
      : history.items.map(row => <p key={row.id} className="text-sm">
        <time className="text-gray-400">{apiDate(row.timestamp).toLocaleString()}</time> · {row.message}
      </p>)}
    {skip > 0 && <button className="btn-secondary" onClick={() => setSkip(skip - 10)}>Newer</button>}
    {history?.has_more && <button className="btn-secondary" onClick={() => setSkip(skip + 10)}>Older</button>}
  </section>
}

const VALIDATION_OPTIONS: ValidationStatus[] = [
  'potential', 'under_investigation', 'confirmed',
  'false_positive', 'not_reproducible', 'accepted_risk',
]
const REMEDIATION_OPTIONS: RemediationStatus[] = [
  'open', 'in_progress', 'fixed', 'partially_fixed', 'wont_fix', 'deferred',
]
const RETEST_OPTIONS: RetestStatus[] = [
  'not_retested', 'fixed', 'still_vulnerable', 'partially_fixed', 'not_reproducible',
]

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div>
      <p className="text-xs text-gray-500 uppercase tracking-wide mb-1">{label}</p>
      {children}
    </div>
  )
}

export default function FindingDetail() {
  const { id } = useParams<{ id: string }>()
  const [finding, setFinding] = useState<Finding | null>(null)
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [saved, setSaved] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const [details, setDetails] = useState({
    title: '', description: '', severity_rationale: '', confidence: '', cvss_version: '',
    owasp_mappings: '', cwe_ids: '', references: '', severity: 'medium' as Finding['severity'],
  })

  // Editable fields
  const [businessImpact, setBusinessImpact] = useState('')
  const [technicalImpact, setTechnicalImpact] = useState('')
  const [rootCause, setRootCause] = useState('')
  const [reproSteps, setReproSteps] = useState('')
  const [remediationGuidance, setRemediationGuidance] = useState('')
  const [validationNotes, setValidationNotes] = useState('')
  const [reviewer, setReviewer] = useState('')
  const [cvssScore, setCvssScore] = useState('')
  const [cvssVector, setCvssVector] = useState('')

  function populate(f: Finding) {
    setFinding(f)
    setDetails({
      severity_rationale: f.severity_rationale ?? '',
      title: f.title, description: f.description ?? '', severity: f.severity,
      confidence: f.confidence ?? '', cvss_version: f.cvss_version ?? '',
      owasp_mappings: f.owasp_mappings?.join('\n') ?? '',
      cwe_ids: f.cwe_ids?.join('\n') ?? '', references: f.references?.join('\n') ?? '',
    })
    setBusinessImpact(f.business_impact ?? '')
    setTechnicalImpact(f.technical_impact ?? '')
    setRootCause(f.root_cause ?? '')
    setReproSteps(f.reproduction_steps ?? '')
    setRemediationGuidance(f.remediation_guidance ?? '')
    setValidationNotes(f.validation_notes ?? '')
    setReviewer(f.reviewer ?? '')
    setCvssScore(f.cvss_score?.toString() ?? '')
    setCvssVector(f.cvss_vector ?? '')
  }

  useEffect(() => {
    if (!id) return
    let active = true
    setLoading(true)
    setError(null)
    setFinding(null)
    findingService.get(id).then((f) => {
      if (!active) return
      populate(f)
    }).catch(() => { if (active) setError('Could not load this finding.') })
      .finally(() => { if (active) setLoading(false) })
    return () => { active = false }
  }, [id])

  async function save() {
    if (!id || !finding) return
    const score = cvssScore.trim() ? Number(cvssScore) : null
    if (!details.title.trim()) return setError('A title is required.')
    if (score !== null && (!Number.isFinite(score) || score < 0 || score > 10))
      return setError('Enter a CVSS score between 0 and 10.')
    const lines = (value: string) => value.split('\n').map(line => line.trim()).filter(Boolean)
    setError(null)
    setSaving(true)
    try {
      const edits = {
        ...details,
        title: details.title.trim(),
        references: lines(details.references),
        owasp_mappings: lines(details.owasp_mappings),
        cwe_ids: lines(details.cwe_ids),
        business_impact: businessImpact,
        technical_impact: technicalImpact,
        root_cause: rootCause,
        reproduction_steps: reproSteps,
        remediation_guidance: remediationGuidance,
        validation_notes: validationNotes,
        reviewer: reviewer,
        cvss_score: score,
        cvss_vector: cvssVector,
      }
      // Never promote an unchanged suggestion to a reviewer-authored value.
      for (const key of Object.keys(edits) as (keyof typeof edits)[]) {
        const value = edits[key]
        const original = finding[key] ?? (Array.isArray(value) ? [] : key === 'cvss_score' ? null : '')
        if (JSON.stringify(value) === JSON.stringify(original)) Reflect.deleteProperty(edits, key)
      }
      if (Object.keys(edits).length) populate(await findingService.update(id, edits))
      setSaved(true)
      setTimeout(() => setSaved(false), 2000)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Save failed')
    } finally {
      setSaving(false)
    }
  }

  async function changeStatus(field: 'validation_status' | 'remediation_status' | 'retest_status', value: string) {
    if (!id || !finding || saving) return
    if (
      field === 'validation_status' &&
      ['false_positive', 'not_reproducible', 'accepted_risk'].includes(value) &&
      !validationNotes.trim() &&
      !(finding.validation_notes ?? '').trim()
    ) {
      setError('Enter validation notes explaining the rationale before setting this status.')
      return
    }
    setSaving(true)
    setError(null)
    try {
      if (field === 'validation_status') {
        const updated = await findingService.validate(
          id,
          value as ValidationStatus,
          validationNotes.trim() || undefined,
          reviewer.trim() || undefined,
        )
        setFinding(updated as Finding)
      } else {
        const updated = await findingService.update(id, { [field]: value })
        setFinding(updated as Finding)
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Update failed')
    } finally {
      setSaving(false)
    }
  }

  if (loading) return <div className="flex justify-center py-16"><LoadingSpinner size={32} /></div>
  if (!finding) return (
    <div className="card border-red-700 text-red-300">{error ?? 'Not found'}</div>
  )

  return (
    <div className="max-w-3xl space-y-5">
      {/* Header */}
      <div className="flex items-start justify-between">
        <div>
          <div className="flex items-center gap-2 mb-1">
            <span className="font-mono text-xs text-gray-500">{finding.finding_code}</span>
            <SeverityBadge severity={finding.severity} />
          </div>
          <h1 className="text-lg font-semibold text-white leading-snug">{finding.title}</h1>
          <p className="text-sm text-gray-500 mt-1">{finding.affected_endpoint ?? '—'}</p>
        </div>
        <Link to={`/findings?assessment_id=${finding.assessment_id}`} className="btn-secondary text-sm flex items-center gap-1.5">
          <ArrowLeft size={14} /> Back
        </Link>
      </div>

      {error && <p role="alert" className="text-red-300">{error}</p>}
      {!!finding.derived_fields?.length && (
        <p className="text-sm text-amber-200" role="note">
          Suggested from the saved observation: {finding.derived_fields.map(key =>
            key === 'reproduction_steps' ? 'evidence review steps' : key.replace(/_/g, ' ')).join(', ')}.
          Review these fields before relying on them. No live retest was performed by this view.
        </p>
      )}
      {finding.cvss_score == null && <p className="text-xs text-gray-400">CVSS unscored. No score was recorded.</p>}
      {/* Status controls */}
      <div className="card">
        <div className="grid grid-cols-3 gap-4">
          <Field label="Validation Status">
            <select
              className="input text-sm py-1.5"
              disabled={saving}
              value={finding.validation_status}
              onChange={(e) => changeStatus('validation_status', e.target.value)}
            >
              {VALIDATION_OPTIONS.map(o => (
                <option key={o} value={o}>{o.replace(/_/g, ' ')}</option>
              ))}
            </select>
          </Field>
          <Field label="Remediation Status">
            <select
              className="input text-sm py-1.5"
              disabled={saving}
              value={finding.remediation_status}
              onChange={(e) => changeStatus('remediation_status', e.target.value)}
            >
              {REMEDIATION_OPTIONS.map(o => (
                <option key={o} value={o}>{o.replace(/_/g, ' ')}</option>
              ))}
            </select>
          </Field>
          <Field label="Retest Status">
            <select
              className="input text-sm py-1.5"
              disabled={saving}
              value={finding.retest_status}
              onChange={(e) => changeStatus('retest_status', e.target.value)}
            >
              {RETEST_OPTIONS.map(o => (
                <option key={o} value={o}>{o.replace(/_/g, ' ')}</option>
              ))}
            </select>
          </Field>
        </div>
      </div>

      {/* Technical detail form */}
      <div className="card space-y-4">
        <h2 className="text-sm font-semibold text-gray-300 uppercase tracking-wide">Technical Details</h2>

        <div className="grid grid-cols-2 gap-4">
          <Field label="Title">
            <input className="input" maxLength={512} value={details.title}
              onChange={e => setDetails({ ...details, title: e.target.value })} />
          </Field>
          <Field label="Severity">
            <select className="input" value={details.severity}
              onChange={e => setDetails({ ...details, severity: e.target.value as Finding['severity'] })}>
              {['critical', 'high', 'medium', 'low', 'informational'].map(value =>
                <option key={value} value={value}>{value}</option>)}
            </select>
          </Field>
          <div className="col-span-2">
            <Field label="Severity rationale">
              <textarea className="input" rows={3} aria-label="Severity rationale" maxLength={4000}
                placeholder="Explain the impact and likelihood behind this rating."
                value={details.severity_rationale}
                onChange={e => setDetails({ ...details, severity_rationale: e.target.value })} />
            </Field>
          </div>
          <Field label="Confidence">
            <input className="input" maxLength={50} value={details.confidence}
              onChange={e => setDetails({ ...details, confidence: e.target.value })} />
          </Field>
          <Field label="CVSS version">
            <input className="input" maxLength={10} value={details.cvss_version}
              onChange={e => setDetails({ ...details, cvss_version: e.target.value })} />
          </Field>
          <Field label="CVSS score (0 to 10)">
            <input
              className="input text-sm py-1.5"
              placeholder="e.g. 7.5"
              value={cvssScore}
              onChange={(e) => setCvssScore(e.target.value)}
            />
          </Field>
          <Field label="CVSS Vector">
            <input
              className="input text-sm py-1.5 font-mono"
              placeholder="CVSS:4.0/AV:N/..."
              value={cvssVector}
              onChange={(e) => setCvssVector(e.target.value)}
            />
          </Field>
        </div>

        <Field label="Description">
          <textarea className="input" rows={4} value={details.description}
            onChange={e => setDetails({ ...details, description: e.target.value })} />
        </Field>

        <Field label="Technical Impact">
          <textarea
            className="input resize-none text-sm"
            rows={3}
            placeholder="Describe technical consequences…"
            value={technicalImpact}
            onChange={(e) => setTechnicalImpact(e.target.value)}
          />
        </Field>

        <Field label="Business Impact">
          <textarea
            className="input resize-none text-sm"
            rows={3}
            placeholder="Describe business / organizational consequences…"
            value={businessImpact}
            onChange={(e) => setBusinessImpact(e.target.value)}
          />
        </Field>

        <Field label="Root Cause">
          <textarea
            className="input resize-none text-sm"
            rows={2}
            placeholder="Underlying cause, if determinable…"
            value={rootCause}
            onChange={(e) => setRootCause(e.target.value)}
          />
        </Field>

        <Field label={finding.derived_fields?.includes('reproduction_steps') ? 'Steps to review saved evidence' : 'Steps to Reproduce'}>
          <textarea
            className="input resize-none text-sm font-mono"
            rows={4}
            placeholder="1. Navigate to…&#10;2. Enter…"
            value={reproSteps}
            onChange={(e) => setReproSteps(e.target.value)}
          />
        </Field>

        <Field label="Remediation Guidance">
          <textarea
            className="input resize-none text-sm"
            rows={3}
            value={remediationGuidance}
            onChange={(e) => setRemediationGuidance(e.target.value)}
          />
        </Field>
      </div>

      {/* Validation notes */}
      <div className="card space-y-3">
        <h2 className="text-sm font-semibold text-gray-300 uppercase tracking-wide">Validation Notes</h2>
        <div className="grid grid-cols-2 gap-4">
          <Field label="Reviewer">
            <input
              className="input text-sm py-1.5"
              placeholder="Name or initials"
              value={reviewer}
              onChange={(e) => setReviewer(e.target.value)}
            />
          </Field>
        </div>
        <Field label="Notes">
          <textarea
            className="input resize-none text-sm"
            rows={3}
            placeholder="Investigation notes, false-positive reasoning…"
            value={validationNotes}
            onChange={(e) => setValidationNotes(e.target.value)}
          />
        </Field>
      </div>

      <div className="card grid sm:grid-cols-3 gap-3 text-sm break-words">
        <Field label="Category">{finding.vulnerability_type || 'Unspecified'}</Field>
        <Field label="Source">{finding.discovered_by || 'Unspecified'}</Field>
        <Field label="Affected asset">{finding.affected_asset || 'Unspecified'}</Field>
      </div>
      <EvidencePanel key={finding.id} findingId={finding.id} />
      <ReviewHistory key={finding.id} finding={finding} />

      <div className="card space-y-3">
        <h2 className="text-sm font-semibold text-gray-300 uppercase tracking-wide">Mappings and references</h2>
        {(['owasp_mappings', 'cwe_ids', 'references'] as const).map((key, index) => (
          <Field key={key} label={['OWASP mappings', 'CWE IDs', 'References'][index] + ' (one per line)'}>
            <textarea className="input text-sm" rows={3} value={details[key]}
              onChange={e => setDetails({ ...details, [key]: e.target.value })} />
          </Field>
        ))}
      </div>
      {error && <p className="text-red-300">{error}</p>}
      {/* Save */}
      <div className="flex gap-3 pb-4">
        <button className="btn-primary flex items-center gap-2 text-sm" onClick={save} disabled={saving}>
          <Save size={14} />
          {saving ? 'Saving…' : saved ? 'Saved ✓' : 'Save Changes'}
        </button>
      </div>
    </div>
  )
}

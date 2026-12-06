import { useEffect, useState } from 'react'
import { useParams, Link } from 'react-router-dom'
import { Save, ArrowLeft, Upload, FileText } from 'lucide-react'
import { findingService } from '../services/findingService'
import type { Finding, ValidationStatus, RemediationStatus, RetestStatus } from '../types'
import SeverityBadge from '../components/common/SeverityBadge'
import LoadingSpinner from '../components/common/LoadingSpinner'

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

  // Evidence
  const [evidenceText, setEvidenceText] = useState('')
  const [evidenceDesc, setEvidenceDesc] = useState('')
  const [evidenceMsg, setEvidenceMsg] = useState<string | null>(null)
  const [capturing, setCapturing] = useState(false)

  useEffect(() => {
    if (!id) return
    findingService.get(id).then((f) => {
      setFinding(f as Finding)
      setBusinessImpact(f.business_impact ?? '')
      setTechnicalImpact(f.technical_impact ?? '')
      setRootCause(f.root_cause ?? '')
      setReproSteps(f.reproduction_steps ?? '')
      setRemediationGuidance(f.remediation_guidance ?? '')
      setValidationNotes(f.validation_notes ?? '')
      setReviewer(f.reviewer ?? '')
      setCvssScore(f.cvss_score?.toString() ?? '')
      setCvssVector(f.cvss_vector ?? '')
    }).catch(() => setError('Finding not found')).finally(() => setLoading(false))
  }, [id])

  async function save() {
    if (!id || !finding) return
    setSaving(true)
    try {
      const updated = await findingService.update(id, {
        business_impact: businessImpact || undefined,
        technical_impact: technicalImpact || undefined,
        root_cause: rootCause || undefined,
        reproduction_steps: reproSteps || undefined,
        remediation_guidance: remediationGuidance || undefined,
        validation_notes: validationNotes || undefined,
        reviewer: reviewer || undefined,
        cvss_score: cvssScore ? parseFloat(cvssScore) : undefined,
        cvss_vector: cvssVector || undefined,
      })
      setFinding(updated as Finding)
      setSaved(true)
      setTimeout(() => setSaved(false), 2000)
    } catch (err: any) {
      setError(err?.detail ?? 'Save failed')
    } finally {
      setSaving(false)
    }
  }

  async function changeStatus(field: 'validation_status' | 'remediation_status' | 'retest_status', value: string) {
    if (!id || !finding) return
    try {
      if (field === 'validation_status') {
        const updated = await findingService.validate(id, value as ValidationStatus)
        setFinding(updated as Finding)
      } else {
        const updated = await findingService.update(id, { [field]: value })
        setFinding(updated as Finding)
      }
    } catch (err: any) {
      setError(err?.detail ?? 'Update failed')
    }
  }

  async function addEvidenceText() {
    if (!id || !evidenceText.trim()) return
    try {
      const res = await fetch(`/api/v1/findings/${id}/evidence`, {
        method: 'POST',
        body: (() => {
          const fd = new FormData()
          fd.append('evidence_type', 'manual_note')
          fd.append('description', evidenceDesc || 'Manual note')
          fd.append('content', evidenceText)
          return fd
        })(),
      })
      if (!res.ok) throw new Error(await res.text())
      setEvidenceText('')
      setEvidenceDesc('')
      setEvidenceMsg('Evidence saved')
      setTimeout(() => setEvidenceMsg(null), 2000)
    } catch (err: any) {
      setEvidenceMsg(`Failed: ${err.message}`)
    }
  }

  // 4f: Capture evidence — calls the backend to probe the affected URL
  async function captureEvidence() {
    if (!id || !finding?.affected_endpoint) return
    setCapturing(true)
    setEvidenceMsg(null)
    try {
      const res = await fetch(`/api/v1/findings/${id}/capture-evidence`, { method: 'POST' })
      if (!res.ok) {
        const data = await res.json().catch(() => ({}))
        throw new Error(data.detail ?? `HTTP ${res.status}`)
      }
      setEvidenceMsg('Evidence captured successfully')
      setTimeout(() => setEvidenceMsg(null), 3000)
    } catch (err: any) {
      setEvidenceMsg(`Capture failed: ${err.message}`)
    } finally {
      setCapturing(false)
    }
  }

  if (loading) return <div className="flex justify-center py-16"><LoadingSpinner size={32} /></div>
  if (error || !finding) return (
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

      {/* Status controls */}
      <div className="card">
        <div className="grid grid-cols-3 gap-4">
          <Field label="Validation Status">
            <select
              className="input text-sm py-1.5"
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
          <Field label="CVSS Score (v4.0)">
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
          <div className="bg-surface-700 rounded p-3 text-sm text-gray-300 leading-relaxed">
            {finding.description ?? '—'}
          </div>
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

        <Field label="Steps to Reproduce">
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

      {/* Scanner evidence */}
      {(finding as any).scanner_raw?.evidence && (
        <div className="card space-y-2">
          <h2 className="text-sm font-semibold text-gray-300 uppercase tracking-wide flex items-center gap-2">
            <FileText size={14} /> Scanner Evidence
          </h2>
          <pre className="bg-surface-900 rounded p-3 text-xs text-gray-400 overflow-x-auto whitespace-pre-wrap font-mono">
            {(finding as any).scanner_raw.evidence}
          </pre>
        </div>
      )}

      {/* Add evidence */}
      <div className="card space-y-3">
        <h2 className="text-sm font-semibold text-gray-300 uppercase tracking-wide">Add Evidence</h2>
        <Field label="Description">
          <input
            className="input text-sm py-1.5"
            placeholder="e.g. HTTP request/response capture"
            value={evidenceDesc}
            onChange={(e) => setEvidenceDesc(e.target.value)}
          />
        </Field>
        <Field label="Evidence Text (HTTP capture, notes, etc.)">
          <textarea
            className="input resize-none text-sm font-mono"
            rows={5}
            placeholder="Paste HTTP request/response or notes…"
            value={evidenceText}
            onChange={(e) => setEvidenceText(e.target.value)}
          />
        </Field>
        <div className="flex gap-2 items-center flex-wrap">
          <button className="btn-secondary text-sm" onClick={addEvidenceText} disabled={!evidenceText.trim()}>
            <Upload size={14} className="inline mr-1" /> Save Evidence
          </button>
          <button
            className="btn-secondary text-sm"
            onClick={captureEvidence}
            disabled={capturing || !finding.affected_endpoint}
            title={!finding.affected_endpoint ? 'No affected endpoint set' : 'Probe the affected URL and capture HTTP response'}
          >
            {capturing ? 'Capturing…' : '📷 Capture Evidence'}
          </button>
          {evidenceMsg && <span className="text-xs text-gray-400">{evidenceMsg}</span>}
        </div>
      </div>

      {/* Mappings */}
      {(finding.owasp_mappings?.length || finding.cwe_ids?.length || finding.references?.length) && (
        <div className="card space-y-2">
          <h2 className="text-sm font-semibold text-gray-300 uppercase tracking-wide">References</h2>
          {finding.owasp_mappings && finding.owasp_mappings.length > 0 && (
            <div className="text-sm"><span className="text-gray-500">OWASP: </span>{finding.owasp_mappings.join(', ')}</div>
          )}
          {finding.cwe_ids && finding.cwe_ids.length > 0 && (
            <div className="text-sm"><span className="text-gray-500">CWE: </span>{finding.cwe_ids.join(', ')}</div>
          )}
          {finding.references && finding.references.length > 0 && (
            <div className="text-sm space-y-0.5">
              <span className="text-gray-500">References:</span>
              {finding.references.map((r, i) => (
                <div key={i}>
                  <a href={r} target="_blank" rel="noopener noreferrer" className="text-accent hover:underline text-xs font-mono break-all">{r}</a>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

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

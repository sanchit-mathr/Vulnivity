import { useState } from 'react'
import { X } from 'lucide-react'
import { assessmentService } from '../../services/assessmentService'
import type { Assessment, ScanProfile } from '../../types'

interface Props {
  assessment: Assessment
  onClose: () => void
  onSaved: (updated: Assessment) => void
}

const SCAN_PROFILES: ScanProfile[] = ['passive', 'standard', 'comprehensive']

export default function EditAssessmentModal({ assessment, onClose, onSaved }: Props) {
  const [name, setName] = useState(assessment.name)
  const [organization, setOrganization] = useState(assessment.organization)
  const [description, setDescription] = useState(assessment.description ?? '')
  const [scanProfile, setScanProfile] = useState<ScanProfile>(assessment.scan_profile)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault()
    setSaving(true)
    setError(null)
    try {
      const updated = await assessmentService.update(assessment.id, {
        name: name.trim(),
        organization: organization.trim(),
        description: description.trim() || undefined,
        scan_profile: scanProfile,
      })
      onSaved(updated)
    } catch (err: any) {
      setError(err?.detail ?? err?.message ?? 'Save failed.')
    } finally {
      setSaving(false)
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/60"
      onClick={(e) => { if (e.target === e.currentTarget) onClose() }}
    >
      <div className="bg-surface-800 border border-surface-600 rounded-lg w-full max-w-md p-6 shadow-xl">
        <div className="flex items-center justify-between mb-5">
          <h2 className="text-base font-semibold text-white">Edit Assessment</h2>
          <button onClick={onClose} className="text-gray-500 hover:text-gray-300 transition-colors">
            <X size={18} />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label className="block text-xs text-gray-400 mb-1">Name</label>
            <input
              className="input w-full"
              value={name}
              onChange={(e) => setName(e.target.value)}
              required
              maxLength={255}
            />
          </div>

          <div>
            <label className="block text-xs text-gray-400 mb-1">Organization</label>
            <input
              className="input w-full"
              value={organization}
              onChange={(e) => setOrganization(e.target.value)}
              required
              maxLength={255}
            />
          </div>

          <div>
            <label className="block text-xs text-gray-400 mb-1">Description</label>
            <textarea
              className="input w-full resize-none"
              rows={3}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Optional description…"
            />
          </div>

          <div>
            <label className="block text-xs text-gray-400 mb-1">Scan Profile</label>
            <select
              className="input w-full"
              value={scanProfile}
              onChange={(e) => setScanProfile(e.target.value as ScanProfile)}
            >
              {SCAN_PROFILES.map((p) => (
                <option key={p} value={p} className="capitalize">
                  {p.charAt(0).toUpperCase() + p.slice(1)}
                </option>
              ))}
            </select>
          </div>

          {error && (
            <p className="text-xs text-red-400">{error}</p>
          )}

          <div className="flex justify-end gap-2 pt-2">
            <button type="button" className="btn-secondary text-sm" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="btn-primary text-sm" disabled={saving || !name.trim() || !organization.trim()}>
              {saving ? 'Saving…' : 'Save'}
            </button>
          </div>
        </form>
      </div>
    </div>
  )
}

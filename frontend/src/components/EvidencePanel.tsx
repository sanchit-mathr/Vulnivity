import { useEffect, useState } from 'react'
import { apiDate, api, downloadFile, evidenceImage } from '../services/api'

interface Evidence {
  id: string
  source: string | null
  evidence_type: string
  file_hash: string | null
  file_path: string | null
  description: string | null
  content: string | null
  created_at: string
}

function filename(item: Evidence) {
  return item.file_path?.split(/[\\/]/).pop() || 'note.txt'
}

function Screenshot({ id }: { id: string }) {
  const [url, setUrl] = useState('')
  const [failed, setFailed] = useState(false)
  useEffect(() => {
    let active = true
    let objectUrl = ''
    evidenceImage(id).then(value => {
      if (!active) return URL.revokeObjectURL(value)
      objectUrl = value
      setUrl(value)
    }).catch(() => { if (active) setFailed(true) })
    return () => {
      active = false
      if (objectUrl) URL.revokeObjectURL(objectUrl)
    }
  }, [id])
  if (failed) return <p role="alert">Screenshot preview unavailable.</p>
  return url ? <img src={url} alt="Evidence screenshot" className="max-h-96 max-w-full object-contain"
    onError={() => setFailed(true)} /> : <p>Loading screenshot...</p>
}

export default function EvidencePanel({ findingId }: { findingId: string }) {
  const path = '/findings/' + findingId + '/evidence'
  const [items, setItems] = useState<Evidence[]>([])
  const [busy, setBusy] = useState(true)
  const [error, setError] = useState('')
  const [upload, setUpload] = useState(false)

  useEffect(() => {
    let active = true
    api.get<Evidence[]>(path)
      .then(rows => { if (active) setItems(rows) })
      .catch(err => { if (active) setError(err.message) })
      .finally(() => { if (active) setBusy(false) })
    return () => { active = false }
  }, [path])

  async function run(action: () => Promise<void>) {
    setError('')
    setBusy(true)
    try {
      await action()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Evidence request failed')
    } finally {
      setBusy(false)
    }
  }

  async function save(form: HTMLFormElement) {
    const data = new FormData(form)
    const file = data.get('file')
    if (file instanceof File) {
      if (!file.size || file.size > 50 * 1024 * 1024) throw new Error('Choose a nonempty file up to 50 MiB.')
      data.set('evidence_type', /\.(png|jpe?g|gif|webp)$/i.test(file.name) ? 'screenshot' : 'manual_note')
    } else if (!String(data.get('content') ?? '').trim()) {
      throw new Error('Enter a note before saving.')
    }
    const item = await api.post<Evidence>(path, data)
    setItems(rows => [...rows, item])
    form.reset()
  }

  return (
    <section className="card space-y-4">
      <h2 className="text-sm font-semibold text-gray-300 uppercase tracking-wide">Evidence ({items.length})</h2>
      {items.map(item => (
        <article key={item.id} className="rounded bg-surface-700 p-3 space-y-2 text-sm">
          <div className="flex flex-wrap gap-3 items-center">
            <span className="flex-1 break-all">{item.description || filename(item)}</span>
            <time className="text-xs text-gray-400">{apiDate(item.created_at).toLocaleString()}</time>
            <button className="btn-secondary text-xs" disabled={busy}
              onClick={() => run(() => downloadFile('/evidence/' + item.id + '/download', filename(item)))}>Download</button>
            <button className="text-red-400 text-xs" disabled={busy} onClick={() => {
              if (window.confirm('Permanently delete this evidence item?')) run(async () => {
                await api.delete('/evidence/' + item.id)
                setItems(rows => rows.filter(row => row.id !== item.id))
              })
            }}>Delete</button>
          </div>
          <details className="text-xs text-gray-400">
            <summary className="cursor-pointer">
              {item.source?.replace(/_/g, ' ') || 'Source unrecorded'} / {item.evidence_type.replace(/_/g, ' ')}
            </summary>
            <p className="mt-1 break-all">Evidence ID {item.id}</p>
            <p className="break-all">SHA-256 {item.file_hash || 'not recorded'}</p>
          </details>
          {item.evidence_type === 'screenshot' && <Screenshot id={item.id} />}
          {item.content && <pre className="whitespace-pre-wrap break-all max-h-48 overflow-auto text-xs">{item.content}</pre>}
        </article>
      ))}
      <form onSubmit={event => {
        event.preventDefault()
        const form = event.currentTarget
        run(() => save(form))
      }}>
        <fieldset disabled={busy} className="space-y-3">
          <label className="block text-sm">Description (optional)
            <input name="description" className="input mt-1" />
          </label>
          <select className="input" aria-label="Evidence format" value={upload ? 'file' : 'note'}
            onChange={event => setUpload(event.target.value === 'file')}>
            <option value="note">Text note</option>
            <option value="file">File upload</option>
          </select>
          <p className="text-xs text-gray-400">
            Remove secrets before saving. Common credentials in notes are masked. Files are stored unchanged.
          </p>
          {upload ? <label className="block text-xs text-gray-400">Screenshot, text, log, XML, JSON, HTML or PCAP up to 50 MiB
            <input className="block mt-2" name="file" type="file" required accept=".png,.jpg,.jpeg,.gif,.webp,.txt,.log,.xml,.json,.html,.pcap" />
          </label> : <textarea className="input font-mono" name="content" aria-label="Evidence note" required rows={4} />}
          <button className="btn-secondary text-sm">{busy ? 'Working…' : 'Save evidence'}</button>
        </fieldset>
      </form>
      {error && <p role="alert" className="text-red-400 text-sm">{error}</p>}
    </section>
  )
}

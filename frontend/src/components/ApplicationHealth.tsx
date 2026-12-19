import { useEffect, useState } from 'react'

type Health = 'checking' | 'online' | 'database' | 'offline'

export function HealthNotice({ state }: { state: Health }) {
  if (state === 'checking') return <p role="status" className="text-xs text-gray-400">Checking local services…</p>
  if (state === 'online') return <p role="status" className="text-xs text-green-400">API connected · Database healthy</p>
  return (
    <div role="alert" className="rounded border border-amber-700 p-3 text-sm text-amber-200">
      {state === 'database'
        ? 'DB-HEALTH — API connected. Database unavailable. Check the backend log.'
        : 'CLIENT-OFFLINE — Cannot reach the API. Check the start.ps1 terminal and configured ports.'}
      {' '}<button type="button" className="underline" onClick={() => window.location.reload()}>Reload</button>
    </div>
  )
}

export default function ApplicationHealth() {
  const [state, setState] = useState<Health>('checking')
  useEffect(() => {
    let stopped = false
    let timer: number
    const controller = new AbortController()
    async function check() {
      try {
        const response = await fetch('/api/v1/health', {
          cache: 'no-store', signal: AbortSignal.any([controller.signal, AbortSignal.timeout(5000)]),
        })
        const result = await response.json()
        if (!stopped) setState(result.error_code === 'DB-HEALTH' ? 'database'
          : response.ok && result.status === 'ok' && result.database === 'ok' ? 'online' : 'offline')
      } catch {
        if (!stopped) setState('offline')
      } finally {
        if (!stopped) timer = window.setTimeout(check, 15000)
      }
    }
    void check()
    return () => {
      stopped = true
      controller.abort()
      window.clearTimeout(timer)
    }
  }, [])
  return <HealthNotice state={state} />
}

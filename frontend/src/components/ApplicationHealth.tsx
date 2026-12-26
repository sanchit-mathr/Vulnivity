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

const HEALTHY_POLL_MS = 60000
const UNHEALTHY_POLL_MS = 15000

export default function ApplicationHealth() {
  const [state, setState] = useState<Health>('checking')
  useEffect(() => {
    let stopped = false
    let timer: number | undefined
    let inflight = false
    const controller = new AbortController()

    function schedule(delayMs: number) {
      if (stopped) return
      window.clearTimeout(timer)
      if (!document.hidden) {
        timer = window.setTimeout(() => { void check() }, delayMs)
      }
    }

    async function check() {
      if (stopped || inflight) return
      if (document.hidden) return
      inflight = true
      let nextDelay = UNHEALTHY_POLL_MS
      try {
        const response = await fetch('/api/v1/health', {
          cache: 'no-store', signal: AbortSignal.any([controller.signal, AbortSignal.timeout(5000)]),
        })
        const result = await response.json()
        const nextState: Health = result.error_code === 'DB-HEALTH' ? 'database'
          : response.ok && result.status === 'ok' && result.database === 'ok' ? 'online' : 'offline'
        if (!stopped) setState(nextState)
        if (nextState === 'online') nextDelay = HEALTHY_POLL_MS
      } catch {
        if (!stopped) setState('offline')
      } finally {
        inflight = false
        schedule(nextDelay)
      }
    }

    function onVisibilityChange() {
      if (document.hidden) {
        window.clearTimeout(timer)
      } else {
        void check()
      }
    }

    document.addEventListener('visibilitychange', onVisibilityChange)
    void check()
    return () => {
      stopped = true
      controller.abort()
      window.clearTimeout(timer)
      document.removeEventListener('visibilitychange', onVisibilityChange)
    }
  }, [])
  return <HealthNotice state={state} />
}

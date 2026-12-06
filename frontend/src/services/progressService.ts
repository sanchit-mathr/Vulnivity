import { api } from './api'

export interface JobDetail {
  id: string
  module: string
  status: string
  started_at: string | null
  completed_at: string | null
  duration_seconds: number | null
  error: string | null
}

export interface LogEntry {
  event_type: string
  message: string
  severity: string
  timestamp: string
}

export interface ProgressSnapshot {
  assessment_id: string
  assessment_code: string
  name: string
  target_url: string
  status: string
  scan_profile: string
  current_phase: string | null
  phase_labels: string[]
  started_at: string | null
  completed_at: string | null
  elapsed_seconds: number | null
  jobs: {
    completed: number
    failed: number
    skipped: number
    pending: number
    running: number
    total: number
  }
  job_details: JobDetail[]
  recent_logs: LogEntry[]
  is_live: boolean
}

export const progressService = {
  get(assessment_id: string) {
    return api.get<ProgressSnapshot>(`/assessments/${assessment_id}/progress`)
  },

  /** Open a WebSocket and call onMessage each time a push arrives. Returns a cleanup fn. */
  subscribe(
    assessment_id: string,
    onMessage: (snap: ProgressSnapshot) => void,
    onClose?: () => void,
    onError?: () => void,
  ): () => void {
    const proto = window.location.protocol === 'https:' ? 'wss' : 'ws'
    const wsUrl = `${proto}://${window.location.host}/api/v1/assessments/${assessment_id}/ws`
    const ws = new WebSocket(wsUrl)

    let pollingInterval: ReturnType<typeof setInterval> | null = null

    function startPolling() {
      if (pollingInterval) return
      onError?.()
      pollingInterval = setInterval(async () => {
        try {
          const snap = await progressService.get(assessment_id)
          onMessage(snap)
        } catch {
          // keep polling; backend may be temporarily unavailable
        }
      }, 5000)
    }

    ws.onmessage = (ev) => {
      try {
        const snap: ProgressSnapshot = JSON.parse(ev.data)
        onMessage(snap)
      } catch {
        // ignore malformed frames
      }
    }
    ws.onclose = () => onClose?.()
    ws.onerror = () => {
      ws.close()
      startPolling()
    }

    return () => {
      if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
        ws.close()
      }
      if (pollingInterval) {
        clearInterval(pollingInterval)
        pollingInterval = null
      }
    }
  },
}

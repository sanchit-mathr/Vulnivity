import { api, getToken } from './api'

export interface JobDetail {
  id: string
  module: string
  tool: string | null
  exit_code: number | null
  status: string
  started_at: string | null
  completed_at: string | null
  duration_seconds: number | null
  result_summary?: string | null
  operations?: Array<{
    tool: string
    status: string
    error_code: string | null
    reason: string | null
    exit_code: number | null
    result_count?: number | null
    parsed_count?: number | null
    accepted_count?: number | null
    saved_count?: number | null
  }>
  error_code?: string | null
  error: string | null
}

export interface LogEntry {
  id: string
  assessment_id: string
  job_id: string | null
  event_type: string
  message: string
  severity: string
  timestamp: string
}

export interface ProgressSnapshot {
  assessment_id: string
  assessment_code: string
  updated_at: string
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
  last_activity_at: string | null
  is_live: boolean
}

export const progressService = {
  get(assessment_id: string) {
    return api.get<ProgressSnapshot>(`/assessments/${assessment_id}/progress`)
  },

  subscribe(
    id: string,
    onMessage: (snap: ProgressSnapshot) => void,
    connection: (state: string) => void,
  ): () => void {
    const scheme = location.protocol === 'https:' ? 'wss' : 'ws'
    const url = scheme + '://' + location.host + '/api/v1/assessments/' + id + '/ws?watch=1'
    let stopped = false
    let socket: WebSocket | undefined
    let retry: ReturnType<typeof setTimeout> | undefined
    let watchdog: ReturnType<typeof setTimeout> | undefined
    let delay = 1000
    let generation = 0

    function deliver(snapshot: ProgressSnapshot) {
      if (stopped || snapshot.assessment_id !== id) return
      onMessage(snapshot)
      if (['completed', 'failed', 'canceled', 'archived'].includes(snapshot.status)) {
        connection('Execution ended')
        stop()
      }
    }

    function connect() {
      if (stopped) return
      const version = ++generation
      const ws = new WebSocket(url)
      socket = ws
      const arm = () => {
        clearTimeout(watchdog)
        watchdog = setTimeout(() => ws.close(), 12000)
      }
      arm()
      ws.onopen = () => { if (!stopped) ws.send(getToken() ?? '') }
      ws.onmessage = event => {
        if (stopped || version !== generation) return
        try {
          const snapshot: ProgressSnapshot = JSON.parse(event.data)
          if (snapshot.assessment_id !== id) return ws.close()
          delay = 1000
          arm()
          connection('Connected')
          deliver(snapshot)
        } catch {
          ws.close()
        }
      }
      ws.onclose = event => {
        if (stopped || generation !== version) return
        clearTimeout(watchdog)
        if (event?.code === 4404) {
          connection('WS-4404 — Assessment not found')
          stop()
          return
        }
        connection(event?.code ? 'WS-' + event.code + ' — Progress disconnected. Retrying' : 'Reconnecting')
        progressService.get(id).then(snapshot => {
          if (generation === version) deliver(snapshot)
        }).catch(() => {
          if (!stopped && generation === version) connection('WS-OFFLINE — Progress offline. Retrying')
        })
        retry = setTimeout(connect, delay)
        delay = Math.min(delay * 2, 15000)
      }
    }

    function stop() {
      stopped = true
      clearTimeout(retry)
      clearTimeout(watchdog)
      socket?.close()
    }

    connection('Connecting')
    connect()
    return stop
  },
}

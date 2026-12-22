/**
 * Base API client using the browser's fetch API.
 * All requests go to /api/v1 which Vite proxies to the FastAPI backend.
 * Browser auth uses HttpOnly SameSite=Strict session cookies plus double-submit CSRF tokens.
 */

const BASE_URL = '/api/v1'
const TOKEN_KEY = 'vulnivity_token'
const CSRF_COOKIE = 'vulnivity_csrf'

export class ApiError extends Error {
  constructor(
    public status: number,
    public detail: string,
    public code = 'HTTP-' + status,
    public requestId?: string,
  ) {
    super(code + ' — ' + detail)
    if (typeof window !== 'undefined' && window.dispatchEvent) {
      window.dispatchEvent(new CustomEvent('vulnivity-error', { detail: this }))
    }
    this.name = 'ApiError'
  }
}

export function getToken(): string | null {
  return localStorage.getItem(TOKEN_KEY)
}

function getCsrfToken(): string | null {
  if (typeof document === 'undefined' || typeof document.cookie !== 'string') return null
  for (const part of document.cookie.split(';')) {
    const trimmed = part.trim()
    if (trimmed.startsWith(`${CSRF_COOKIE}=`)) {
      return decodeURIComponent(trimmed.slice(CSRF_COOKIE.length + 1))
    }
  }
  return null
}

async function send(
  method: string,
  path: string,
  body?: unknown,
): Promise<Response> {
  const url = `${BASE_URL}${path}`
  const headers: Record<string, string> = {
    Accept: '*/*',
  }
  const token = getToken()
  const isUnauthPost = path === '/auth/token' || path === '/auth/setup'
  if (token && !isUnauthPost) {
    headers['Authorization'] = `Bearer ${token}`
  }
  const upperMethod = method.toUpperCase()
  if (!['GET', 'HEAD', 'OPTIONS'].includes(upperMethod)) {
    const csrf = getCsrfToken()
    if (csrf) {
      headers['X-CSRF-Token'] = csrf
    }
  }

  const init: RequestInit = { method, headers, credentials: 'same-origin' }
  if (body instanceof FormData || body instanceof URLSearchParams) {
    init.body = body
  } else if (body !== undefined) {
    headers['Content-Type'] = 'application/json'
    init.body = JSON.stringify(body)
  }

  let response: Response
  try {
    response = await fetch(url, init)
  } catch {
    throw new ApiError(0, 'Cannot reach the local application. Check the connection.', 'CLIENT-NETWORK')
  }

  if (!response.ok) {
    let detail = 'Request failed (HTTP ' + response.status + ').'
    let code = response.headers.get('X-Error-Code') || 'HTTP-' + response.status
    let requestId = response.headers.get('X-Request-ID') || undefined
    try {
      const json = await response.json()
      if (typeof json.error_code === 'string') code = json.error_code
      if (typeof json.request_id === 'string') requestId = json.request_id
      if (typeof json.detail === 'string') detail = json.detail
      else if (Array.isArray(json.detail)) {
        detail = json.detail.map((issue: { msg: string }) => issue.msg).join(', ') || detail
      }
    } catch {
      if ([500, 502, 503, 504].includes(response.status) && !requestId && !response.headers.has('X-Error-Code')) {
        code = 'CLIENT-PROXY'
        detail = 'The local API did not respond through Vite. Check the start.ps1 terminal and configured ports.'
      }
    }
    if (response.status === 401 && !isUnauthPost) {
      if (typeof localStorage !== 'undefined') localStorage.removeItem(TOKEN_KEY)
      window.dispatchEvent(new Event('vulnivity-session-expired'))
      detail = 'Session expired. Please sign in again.'
    }
    throw new ApiError(response.status, detail, code, requestId)
  }

  return response
}

async function readBlob(response: Response) {
  try {
    return await response.blob()
  } catch {
    throw new ApiError(response.status, 'File transfer interrupted.', 'CLIENT-DOWNLOAD',
      response.headers.get('X-Request-ID') || undefined)
  }
}

export async function evidenceImage(id: string) {
  const response = await send('GET', '/evidence/' + id + '/download')
  const blob = await readBlob(response)
  const header = new Uint8Array(await blob.slice(0, 12).arrayBuffer())
  const magic = String.fromCharCode(...header)
  const type = magic.startsWith('\x89PNG\r\n\x1a\n') ? 'image/png'
    : magic.startsWith('\xff\xd8\xff') ? 'image/jpeg'
    : /^GIF8[79]a/.test(magic) ? 'image/gif'
    : magic.startsWith('RIFF') && magic.slice(8) === 'WEBP' ? 'image/webp' : ''
  if (!type) throw new ApiError(0, 'Unsupported screenshot format.', 'CLIENT-IMAGE',
    response.headers.get('X-Request-ID') || undefined)
  return URL.createObjectURL(blob.slice(0, blob.size, type))
}

export async function downloadFile(path: string, name: string) {
  const response = await send('GET', path)
  const url = URL.createObjectURL(await readBlob(response))
  const link = document.createElement('a')
  link.href = url
  link.download = name
  link.click()
  window.setTimeout(() => URL.revokeObjectURL(url), 30000)
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const response = await send(method, path, body)
  if (response.status === 204) {
    return undefined as T
  }

  try {
    return await response.json() as T
  } catch {
    throw new ApiError(response.status, 'Invalid response from the application.', 'CLIENT-RESPONSE',
      response.headers.get('X-Request-ID') || undefined)
  }
}

export const api = {
  get: <T>(path: string) => request<T>('GET', path),
  post: <T>(path: string, body?: unknown) => request<T>('POST', path, body),
  patch: <T>(path: string, body?: unknown) => request<T>('PATCH', path, body),
  put: <T>(path: string, body?: unknown) => request<T>('PUT', path, body),
  delete: <T>(path: string) => request<T>('DELETE', path),
}

// SQLite returns UTC timestamps without a zone on reload.
export function apiDate(value: string) {
  return new Date(/(?:Z|[+-]\d{2}:\d{2})$/i.test(value) ? value : value + 'Z')
}

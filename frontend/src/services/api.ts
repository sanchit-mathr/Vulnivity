/**
 * Base API client using the browser's fetch API.
 * All requests go to /api/v1 which Vite proxies to the FastAPI backend.
 * JWT token is read from localStorage and attached as a Bearer header.
 */

const BASE_URL = '/api/v1'
const TOKEN_KEY = 'vulnivity_token'

export class ApiError extends Error {
  constructor(
    public status: number,
    public detail: string,
  ) {
    super(detail)
    this.name = 'ApiError'
  }
}

export function getToken(): string | null {
  return localStorage.getItem(TOKEN_KEY)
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
  if (token) {
    headers['Authorization'] = `Bearer ${token}`
  }

  const init: RequestInit = { method, headers }
  if (body instanceof FormData) {
    init.body = body
  } else if (body !== undefined) {
    headers['Content-Type'] = 'application/json'
    init.body = JSON.stringify(body)
  }

  const response = await fetch(url, init)

  if (response.status === 401) {
    // Clear stale token and reload to show login page
    localStorage.removeItem(TOKEN_KEY)
    window.location.reload()
    throw new ApiError(401, 'Session expired. Please log in again.')
  }

  if (!response.ok) {
    let detail = `HTTP ${response.status}`
    try {
      const json = await response.json()
      if (typeof json.detail === 'string') detail = json.detail
      else if (Array.isArray(json.detail)) {
        detail = json.detail.map((issue: { msg: string }) => issue.msg).join(', ') || detail
      }
    } catch {
      // ignore parse error
    }
    throw new ApiError(response.status, detail)
  }

  return response
}

export async function evidenceImage(id: string) {
  const response = await send('GET', '/evidence/' + id + '/download')
  const blob = await response.blob()
  const header = new Uint8Array(await blob.slice(0, 12).arrayBuffer())
  const magic = String.fromCharCode(...header)
  const type = magic.startsWith('\x89PNG\r\n\x1a\n') ? 'image/png'
    : magic.startsWith('\xff\xd8\xff') ? 'image/jpeg'
    : /^GIF8[79]a/.test(magic) ? 'image/gif'
    : magic.startsWith('RIFF') && magic.slice(8) === 'WEBP' ? 'image/webp' : ''
  if (!type) throw new Error('Unsupported screenshot format.')
  return URL.createObjectURL(blob.slice(0, blob.size, type))
}

export async function downloadFile(path: string, name: string) {
  const response = await send('GET', path)
  const url = URL.createObjectURL(await response.blob())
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

  return response.json() as Promise<T>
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

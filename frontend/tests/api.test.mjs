import assert from 'node:assert/strict'
import test from 'node:test'
import { readFileSync } from 'node:fs'
import ts from 'typescript'

const source = readFileSync(new URL('../src/services/api.ts', import.meta.url), 'utf8')
const js = ts.transpile(source, { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2020 })
const { api, downloadFile, apiDate } = await import('data:text/javascript,' + encodeURIComponent(js))
globalThis.localStorage = { getItem: key => key === 'vulnivity_token' ? 'test-token' : null }

test('multipart upload preserves browser boundary and bearer token', async t => {
  const body = new FormData()
  body.append('content', 'review')
  globalThis.fetch = t.mock.fn(async (url, init) => {
    const request = new Request('http://localhost' + url, init)
    assert.equal(request.headers.get('Authorization'), 'Bearer test-token')
    assert.match(request.headers.get('Content-Type'), /^multipart\/form-data; boundary=/)
    assert.equal((await request.formData()).get('content'), 'review')
    return Response.json({ id: 1 })
  })
  assert.deepEqual(await api.post('/findings/1/evidence', body), { id: 1 })
})

test('authenticated PDF download releases the blob URL', async t => {
  const link = { click: t.mock.fn() }
  globalThis.document = { createElement: () => link }
  globalThis.window = { setTimeout: callback => callback() }
  globalThis.fetch = t.mock.fn(async (url, init) => {
    assert.equal(url, '/api/v1/reports/1/download')
    assert.equal(init.headers.Authorization, 'Bearer test-token')
    return new Response('%PDF-')
  })
  const revoke = t.mock.method(URL, 'revokeObjectURL')
  await downloadFile('/reports/1/download', 'report.pdf')
  assert.equal(link.download, 'report.pdf')
  assert.equal(link.click.mock.callCount(), 1)
  assert.equal(revoke.mock.calls[0].arguments[0], link.href)
})

test('stored UTC and explicit time zones represent the same instant', () => {
  assert.equal(apiDate('2026-12-13T10:00:00').toISOString(), '2026-12-13T10:00:00.000Z')
  assert.equal(apiDate('2026-12-13T15:30:00+05:30').toISOString(), '2026-12-13T10:00:00.000Z')
})

test('API errors retain code, field message and request ID', async () => {
  globalThis.fetch = async () => Response.json({
    error_code: 'REPORTS-422', detail: [{ msg: 'Invalid format' }], request_id: 'req-1',
  }, { status: 422 })
  await assert.rejects(api.post('/reports', {}), err =>
    err.code === 'REPORTS-422' && err.requestId === 'req-1' && err.message.includes('Invalid format'))
})

test('transport failures and invalid response bodies get client codes', async () => {
  globalThis.fetch = async () => { throw new TypeError('PRIVATE_MARKER') }
  await assert.rejects(api.get('/settings'), err =>
    err.code === 'CLIENT-NETWORK' && !err.message.includes('PRIVATE_MARKER'))
  globalThis.fetch = async () => new Response('not JSON', { headers: { 'X-Request-ID': 'req-2' } })
  await assert.rejects(api.get('/settings'), err =>
    err.code === 'CLIENT-RESPONSE' && err.requestId === 'req-2')
})

test('sign in sends form data without a stale bearer token and keeps authentication errors', async () => {
  globalThis.fetch = async (url, init) => {
    assert.equal(init.headers.Authorization, undefined)
    assert.ok(init.body instanceof URLSearchParams)
    return Response.json({ error_code: 'AUTH-401', detail: 'Sign in failed' }, { status: 401 })
  }
  await assert.rejects(api.post('/auth/token', new URLSearchParams()), err => err.code === 'AUTH-401')
})

test('download failures carry the global diagnostic event', async () => {
  let received
  globalThis.window = new EventTarget()
  window.addEventListener('vulnivity-error', e => { received = e.detail })
  globalThis.fetch = async () => new Response('Bad Gateway', {
    status: 502, headers: { 'X-Request-ID': 'req-3' },
  })
  await assert.rejects(downloadFile('/reports/missing', 'missing.pdf'), err =>
    err.code === 'HTTP-502' && err === received && err.requestId === 'req-3')
})


test('an empty Vite proxy error gives a local connection diagnostic', async t => {
  globalThis.fetch = t.mock.fn(async () => new Response('', { status: 500 }))
  await assert.rejects(api.get('/health'), error =>
    error.code === 'CLIENT-PROXY' && error.detail.includes('start.ps1'))
})


test('mutating requests attach same-origin credentials and CSRF header from cookie', async t => {
  const prevDoc = globalThis.document
  globalThis.document = { cookie: 'vulnivity_csrf=csrf-abc-123' }
  try {
    globalThis.fetch = t.mock.fn(async (_url, init) => {
      assert.equal(init.credentials, 'same-origin')
      assert.equal(init.headers['X-CSRF-Token'], 'csrf-abc-123')
      return Response.json({ status: 'ok' })
    })
    assert.deepEqual(await api.post('/auth/logout'), { status: 'ok' })
  } finally {
    globalThis.document = prevDoc
  }
})

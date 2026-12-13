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

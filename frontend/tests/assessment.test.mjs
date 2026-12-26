import assert from 'node:assert/strict'
import test from 'node:test'
import React from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { StaticRouter } from 'react-router-dom'
import { createServer } from 'vite'

test('assessment form displays scope and authorization before saving', async () => {
  const server = await createServer({ server: { middlewareMode: true, hmr: false, watch: null },
    optimizeDeps: { noDiscovery: true }, appType: 'custom' })
  try {
    const { default: Form } = await server.ssrLoadModule('/src/pages/NewAssessment.tsx')
    const markup = renderToStaticMarkup(React.createElement(StaticRouter,
      { location: '/assessments/new' }, React.createElement(Form)))
    const labels = ['Target information', 'Authorized scope', 'Assessment profile',
      'Review before saving', 'auth_confirm', 'Create Assessment']
    let position = -1
    for (const label of labels) {
      const next = markup.indexOf(label)
      assert.ok(next > position, label)
      position = next
    }
    assert.doesNotMatch(markup, /Environment|Start Scan|type="checkbox"[^>]*checked/)
    assert.match(markup, /Saving does not start any activity/)
  } finally {
    await server.close()
  }
})


test('activity stream reconnects, ignores other assessments and stops after completion', async t => {
  const server = await createServer({ server: { middlewareMode: true, hmr: false, watch: null },
    optimizeDeps: { noDiscovery: true }, appType: 'custom' })
  const sockets = []
  const states = []
  const received = []
  const saved = new Map()
  function stub(key, value) {
    saved.set(key, Object.getOwnPropertyDescriptor(globalThis, key))
    Object.defineProperty(globalThis, key, { value, configurable: true })
  }
  let stop
  try {
    const { progressService } = await server.ssrLoadModule('/src/services/progressService.ts')
    stub('location', { host: 'localhost', protocol: 'http:' })
    stub('localStorage', { getItem: () => 'test-session' })
    stub('WebSocket', class {
      constructor(url) { this.url = url; sockets.push(this) }
      send(value) { this.sent = value }
      close() { this.closed = true }
    })
    t.mock.method(progressService, 'get', async () => ({ assessment_id: 'one', status: 'pending' }))
    stop = progressService.subscribe('one', row => received.push(row.status), state => states.push(state))
    sockets[0].onopen()
    assert.equal(sockets[0].sent, 'test-session')
    assert.ok(!sockets[0].url.includes('test-session'))
    sockets[0].onclose()
    await new Promise(resolve => setTimeout(resolve, 1150))
    assert.equal(sockets.length, 2)
    assert.deepEqual(received, ['pending'])
    assert.ok(states.includes('Reconnecting'))
    const send = (socket, id, status) =>
      socket.onmessage({ data: JSON.stringify({ assessment_id: id, status }) })
    send(sockets[0], 'two', 'failed')
    send(sockets[1], 'one', 'completed')
    assert.deepEqual(received, ['pending', 'completed'])
    assert.equal(states.at(-1), 'Execution ended')
    assert.ok(sockets[1].closed)
    sockets[1].onclose()
    assert.equal(progressService.get.mock.callCount(), 1)
    stop = progressService.subscribe('one', () => {}, state => states.push(state))
    sockets[2].onclose({ code: 4404 })
    assert.match(states.at(-1), /WS-4404/)
    assert.equal(progressService.get.mock.callCount(), 1)
  } finally {
    stop?.()
    for (const [key, descriptor] of saved) {
      if (descriptor) Object.defineProperty(globalThis, key, descriptor)
      else delete globalThis[key]
    }
    await server.close()
  }
})


test('activity outcomes preserve missing values and separate filtering from zero results', async () => {
  const server = await createServer({ server: { middlewareMode: true, hmr: false, watch: null },
    optimizeDeps: { noDiscovery: true }, appType: 'custom' })
  try {
    const { OperationOutcome } = await server.ssrLoadModule('/src/components/assessments/ActivityHistory.tsx')
    for (const [status, exit, parsed, accepted, saved, expected] of [
      ['completed', 0, 5, 4, 2, 'Saved 2'],
      ['completed', 0, 0, 0, 0, 'zero parsed results'],
      ['completed', 0, 5, 0, 0, 'all parsed results filtered out'],
      ['skipped', null, null, null, null, 'skipped'],
      ['timed_out', null, null, null, null, 'timed out'],
      ['launch_failed', null, null, null, null, 'launch failed'],
      ['failed', 13, null, null, null, 'Exit 13'],
      ['returned', null, null, null, null, 'completion unverified'],
    ]) {
      const row = { tool: 'katana', message: 'Fixture reason', details: {
        status, exit_code: exit, parsed_count: parsed, accepted_count: accepted, saved_count: saved,
      } }
      const html = renderToStaticMarkup(React.createElement(OperationOutcome, { row }))
      for (const text of ['Web crawling', 'Fixture reason', expected, 'Parsed ' + (parsed ?? 'unknown')]) {
        assert.ok(html.includes(text), html)
      }
    }
  } finally { await server.close() }
})


test('service health distinguishes lost API and database failure', async () => {
  const server = await createServer({ server: { middlewareMode: true, hmr: false, watch: null },
    optimizeDeps: { noDiscovery: true }, appType: 'custom' })
  try {
    const { HealthNotice } = await server.ssrLoadModule('/src/components/ApplicationHealth.tsx')
    for (const [state, text] of [['online', 'Database healthy'], ['offline', 'CLIENT-OFFLINE'], ['database', 'DB-HEALTH']]) {
      assert.ok(renderToStaticMarkup(React.createElement(HealthNotice, { state })).includes(text))
    }
  } finally { await server.close() }
})


test('activity history renders always-visible disabled clear filters button and multi-select controls', async () => {
  const server = await createServer({ server: { middlewareMode: true, hmr: false, watch: null },
    optimizeDeps: { noDiscovery: true }, appType: 'custom' })
  try {
    const { default: ActivityHistory } = await server.ssrLoadModule('/src/components/assessments/ActivityHistory.tsx')
    const html = renderToStaticMarkup(React.createElement(ActivityHistory, {
      id: 'test-assessment',
      connection: 'Connected',
      running: false,
      progress: null,
    }))
    assert.match(html, /<button[^>]*disabled=""[^>]*>Clear filters<\/button>/)
    assert.match(html, /aria-label="Activity level"[^>]*aria-haspopup="listbox"/)
    assert.match(html, /aria-label="Activity phase"[^>]*aria-haspopup="listbox"/)
    assert.match(html, /aria-label="Activity tool"[^>]*aria-haspopup="listbox"/)
  } finally { await server.close() }
})


test('login page removes default password hint and renders first-time setup flow', async () => {
  const server = await createServer({ server: { middlewareMode: true, hmr: false, watch: null },
    optimizeDeps: { noDiscovery: true }, appType: 'custom' })
  try {
    const { default: Login } = await server.ssrLoadModule('/src/pages/Login.tsx')
    const signInHtml = renderToStaticMarkup(React.createElement(Login, { setupRequired: false, onLogin: () => {} }))
    assert.doesNotMatch(signInHtml, /Default: vulnivity/)
    assert.match(signInHtml, /Sign in/)

    const setupHtml = renderToStaticMarkup(React.createElement(Login, { setupRequired: true, onLogin: () => {} }))
    assert.doesNotMatch(setupHtml, /Default: vulnivity/)
    assert.match(setupHtml, /Create Admin Password/)
    assert.match(setupHtml, /Confirm Password/)
  } finally { await server.close() }
})

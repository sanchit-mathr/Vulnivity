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
  } finally {
    stop?.()
    for (const [key, descriptor] of saved) {
      if (descriptor) Object.defineProperty(globalThis, key, descriptor)
      else delete globalThis[key]
    }
    await server.close()
  }
})

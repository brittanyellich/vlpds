import assert from 'node:assert/strict'
import { test } from 'node:test'
import { agentStop } from '../src/lib/agentStop.ts'

Object.defineProperty(globalThis, 'location', { value: { protocol: 'https:' }, configurable: true })
const session = { did: 'did:web:owner.example', accessJwt: 'fixture' }
const agent = 'did:web:agent.example'
const view = { agent, owner: session.did, csrf: 'a'.repeat(43) }

test('review never stops, confirmation stays bound to the same account and target', async t => {
  let calls = 0
  t.mock.method(globalThis, 'fetch', async (path: string, init: RequestInit) => {
    assert.equal(path, '/account/agent-stop')
    assert.equal(init.method, 'POST')
    assert.equal(init.redirect, 'error')
    assert.equal(init.credentials, 'same-origin')
    assert.equal(init.mode, 'same-origin')
    assert.equal(init.cache, 'no-store')
    assert.equal(new Headers(init.headers).get('Authorization'), 'Bearer fixture')
    const body = JSON.parse(String(init.body))
    if (++calls === 1) {
      assert.deepEqual(body, { action: 'review', agent })
      return Response.json(view)
    }
    assert.deepEqual(body, { action: 'stop', agent, csrf: view.csrf })
    return new Response(null, { status: 204 })
  })
  const review = await agentStop(session, agent)
  assert.deepEqual(review, view)
  await assert.rejects(agentStop({ ...session, did: 'did:web:other.example' }, agent, review))
  await assert.rejects(agentStop(session, 'did:web:other.example', review))
  assert.equal(calls, 1)
  assert.equal(await agentStop(session, agent, review), null)
  assert.equal(calls, 2)
})

test('wrong target, failed cleanup and an ambiguous response never count as success', async t => {
  const responses = [Response.json({ ...view, agent: session.did }), new Response(null, {status: 503}), Response.json({})]
  t.mock.method(globalThis, 'fetch', async () => responses.shift())
  await assert.rejects(agentStop(session, agent))
  await assert.rejects(agentStop(session, agent, view))
  await assert.rejects(agentStop(session, agent, view))
  assert.equal(responses.length, 0)
})

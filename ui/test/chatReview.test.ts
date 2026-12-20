import assert from 'node:assert/strict'
import { test } from 'node:test'
import { decideReview, loadReview } from '../src/lib/chatReview.ts'

const session = { did: 'did:web:owner.example', accessJwt: 'synthetic-bearer' }
const view = {
  owner: session.did, agent: 'did:web:agent.example', policy: 'chat-participant-v1:list_rooms,start,history,send',
  host: 'b'.repeat(64), digest: 'c'.repeat(64), csrf: 'd'.repeat(43),
  client: 'https://client.example', resource: 'https://service.example', redirect: 'https://client.example/return',
}
const signal = new AbortController().signal
Object.defineProperty(globalThis, 'location', { value: { protocol: 'https:' }, configurable: true })

test('review and decision use only the fixed same-origin endpoint with the account session', async t => {
  const requests: RequestInit[] = []
  t.mock.method(globalThis, 'fetch', async (url: string, init: RequestInit) => {
    assert.equal(url, '/account/chat/review')
    assert.equal(init.mode, 'same-origin')
    assert.equal(init.credentials, 'same-origin')
    assert.equal(init.redirect, 'error')
    assert.equal(init.cache, 'no-store')
    assert.equal(init.referrerPolicy, 'no-referrer')
    assert.equal(new Headers(init.headers).get('Authorization'), 'Bearer ' + session.accessJwt)
    requests.push(init)
    if (init.method === 'GET') return Response.json(view)
    return new Response(requests.length === 2 ? 'Approved' : 'Denied')
  })
  const review = await loadReview(session, signal)
  await decideReview(session, review, signal, { password: 'synthetic +&', factor: 'synthetic-factor' })
  await decideReview(session, review, signal)
  assert.equal(requests[0].body, undefined)
  assert.deepEqual(Object.fromEntries(requests[1].body as URLSearchParams), {
    decision: 'approve', csrf: view.csrf, digest: view.digest, password: 'synthetic +&', factor: 'synthetic-factor',
  })
  assert.deepEqual(Object.fromEntries(requests[2].body as URLSearchParams), { decision: 'deny', csrf: view.csrf })
})

test('wrong owner, scope drift, invalid bindings and HTML fallback fail closed', async t => {
  const responses = [{ owner: view.agent }, { policy: 'admin' }, { digest: '' }, { csrf: '' }].map(p => Response.json({ ...view, ...p }))
  responses.push(new Response('<html>'), new Response('denied', { status: 403 }))
  t.mock.method(globalThis, 'fetch', async () => responses.shift())
  while (responses.length) await assert.rejects(loadReview(session, signal))
})

test('no cross-account submit, automatic retry or response reflection', async t => {
  const fetch = t.mock.method(globalThis, 'fetch', async () => new Response('unexpected'))
  await assert.rejects(decideReview({ ...session, did: view.agent }, view, signal))
  await assert.rejects(decideReview(session, view, signal, { password: '', factor: '' }))
  assert.equal(fetch.mock.callCount(), 0)
  await assert.rejects(decideReview(session, view, signal), /Decision unconfirmed/)
  assert.equal(fetch.mock.callCount(), 1)
  fetch.mock.mockImplementation(async () => { throw new Error('connection lost') })
  await assert.rejects(decideReview(session, view, signal))
  assert.equal(fetch.mock.callCount(), 2)
})

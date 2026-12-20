import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { enrollmentIntent, enrollmentStep } from '../src/lib/chatEnrollment.ts'

const session = { did: 'did:web:owner.example', accessJwt: 'fixture' }
const pilot = { owner: session.did, agent: 'did:web:agent.example', host_spki_sha256: Array(32).fill(7) }
const csrf = 'a'.repeat(43)
const signal = new AbortController().signal
Object.defineProperty(globalThis, 'location', { value: { protocol: 'https:' }, configurable: true })

test('separate owner and confirmation tokens, readiness before a single password POST', async t => {
  let calls = 0
  const confirm = 'b'.repeat(43)
  t.mock.method(globalThis, 'fetch', async (url: string, init: RequestInit) => {
    assert.equal(url, '/account/chat/enrollment')
    assert.equal(init.mode, 'same-origin')
    assert.equal(init.redirect, 'error')
    assert.equal(init.cache, 'no-store')
    assert.equal(new Headers(init.headers).get('Authorization'), 'Bearer fixture')
    if (++calls === 1) return Response.json({ pilot, csrf })
    const data = Object.fromEntries(init.body as URLSearchParams)
    if (calls === 2) {
      assert.deepEqual(data, { decision: 'begin', csrf })
      return Response.json({ csrf: confirm })
    }
    if (calls <= 4) {
      assert.deepEqual(data, { decision: 'ready', csrf: confirm })
      return new Response(null, { status: calls === 3 ? 202 : 204 })
    }
    assert.deepEqual(data, { decision: 'confirm', csrf: confirm, password: 'synthetic &+', factor: '123' })
    throw new Error('lost response')
  })
  const view = await enrollmentIntent(session, signal)
  assert.equal(view.fingerprint, '07'.repeat(32))
  await assert.rejects(enrollmentStep({ ...session, did: pilot.agent }, view, signal, { decision: 'begin' }))
  const pending = await enrollmentStep(session, view, signal, { decision: 'begin' })
  assert.ok(typeof pending === 'object')
  for (const expected of [false, true]) assert.equal(await enrollmentStep(session, pending, signal, { decision: 'ready' }), expected)
  await assert.rejects(enrollmentStep(session, pending, signal, { decision: 'confirm', password: 'synthetic &+', factor: '123' }), /lost response/)
  assert.equal(calls, 5)
})

test('reject mismatched accounts and invalid host pins', async t => {
  let next = pilot
  t.mock.method(globalThis, 'fetch', async () => Response.json({ pilot: next, csrf }))
  for (const change of [{ owner: pilot.agent }, { host_spki_sha256: [1] }, { host_spki_sha256: Array(32).fill(0) }]) {
    next = { ...pilot, ...change }
    await assert.rejects(enrollmentIntent(session, signal))
  }
})

test('confirmation pairs the password with the agent DID, never the owner login', () => {
  const page = readFileSync(new URL('../src/pages/account/ChatEnrollment.tsx', import.meta.url), 'utf8')
  const confirmation = page.split("{phase === 'confirm' && <>")[1]?.split('</>')[0]
  assert.ok(confirmation)
  assert.match(confirmation, /<input hidden readOnly type="text" autoComplete="username" value=\{view\.agent\} \/>/)
  assert.match(confirmation, /type="password" autoComplete="new-password"/)
  assert.doesNotMatch(confirmation, /view\.owner|current-password/)
})

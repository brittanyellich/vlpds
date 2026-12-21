import assert from 'node:assert/strict'
import { test } from 'node:test'
import { listPairs, review, decide, groupedFingerprint, exactExpiry, pastedFingerprint, policy } from '../src/lib/vaultApproval.ts'
import { owner, csrf, access, first, second, third, proposal } from './vaultPairs.fixture.mjs'

Object.defineProperty(globalThis, 'location', { value: { protocol: 'https:' }, configurable: true })
const signal = new AbortController().signal
const proof = { password: 'synthetic', factor: '123456' }
const response = { ...second, csrf, access }

test('fingerprint grouping preserves case, punctuation and the final three characters', () => {
  const raw = 'aA0_-Zz9'.repeat(5) + 'b-Q'
  const display = groupedFingerprint(raw)
  assert.equal(display, 'aA0_ -Zz9 '.repeat(5) + 'b-Q')
  assert.equal(display.replaceAll(' ', ''), raw)
  assert.throws(() => groupedFingerprint(display))
  assert.throws(() => groupedFingerprint(raw.slice(1)))
})

test('owner list and targeted withdrawal use exact pair, version, policy and no credentials in decision body', async t => {
  const calls: object[] = []
  t.mock.method(globalThis, 'fetch', async (url: string, init: RequestInit) => {
    assert.equal(url, '/account/vault-read')
    assert.equal(init.method, 'POST')
    assert.equal(init.redirect, 'error')
    assert.equal(init.mode, 'same-origin')
    assert.equal(init.credentials, 'same-origin')
    assert.equal(init.cache, 'no-store')
    assert.equal(init.referrerPolicy, 'no-referrer')
    const body = JSON.parse(String(init.body))
    calls.push(body)
    if (body.action === 'list') return Response.json({ pairs: [first, second, third], incomplete: false })
    if (body.action === 'review-current') return Response.json(response)
    return new Response(null, { status: 204 })
  })
  const { pairs: rows, incomplete } = await listPairs(owner, signal)
  assert.equal(incomplete, false)
  assert.deepEqual(rows, [first, second, third])
  const view = await review(owner, signal, rows[1])
  await assert.rejects(decide(owner, signal, view, proof))
  await assert.rejects(decide(owner, signal, { ...view, terms: first.terms }))
  await assert.rejects(decide({ ...owner, accessJwt: 'changed' }, signal, view))
  await decide(owner, signal, view)
  await assert.rejects(decide(owner, signal, view))
  assert.deepEqual(calls, [{ action: 'list' },
    { action: 'review-current', agent: second.terms.agent, skey: second.terms.skey, version: second.version },
    { action: 'revoke', ...proposal(second.terms), version: second.version, csrf }])
})

test('one explicit approval, no owner override and no replay after stale refusal', async t => {
  const calls: object[] = []
  t.mock.method(globalThis, 'fetch', async (_url: string, init: RequestInit) => {
    const body = JSON.parse(String(init.body))
    calls.push(body)
    return body.action === 'review' ? Response.json(response) : new Response('sensitive', { status: 403 })
  })
  const pin = proposal(second.terms)
  const view = await review(owner, signal, pin)
  assert.ok(Object.isFrozen(view.terms.pages))
  await assert.rejects(decide(owner, signal, view))
  await assert.rejects(decide(owner, signal, view, proof), { message: 'Vault review unavailable' })
  await assert.rejects(decide(owner, signal, view, proof))
  assert.deepEqual(calls, [{ action: 'review', ...pin }, { action: 'approve', ...pin, version: second.version, csrf, ...proof }])
})

test('changed terms, swapped readers or vaults, stale version and widened policy fail closed', async t => {
  let body = response
  t.mock.method(globalThis, 'fetch', async () => Response.json(body))
  for (const change of [first.terms, third.terms, { owner: first.terms.agent }, { agent: owner.did },
    { action: 'write' }, { pages: 'whole' }, { pages: ['page2'] }, { pages: undefined },
    { expires: second.terms.expires + 1 }, { client: third.terms.client }, { jkt: first.terms.jkt }]) {
    body = { ...response, terms: { ...second.terms, ...change } }
    await assert.rejects(review(owner, signal, second))
    await assert.rejects(review(owner, signal, proposal(second.terms)))
  }
  body = { ...response, version: 'replacement' }
  await assert.rejects(review(owner, signal, second))
})

test('partial responses retain unrelated pairs and quarantine ambiguous versions in either order', async t => {
  let body: unknown
  t.mock.method(globalThis, 'fetch', async () => Response.json(body))
  for (const pairs of [null, {}]) {
    body = { pairs, incomplete: false }
    await assert.rejects(listPairs(owner, signal))
  }
  for (const incomplete of [true, undefined, 'false', null, 0]) {
    body = { pairs: [first, third], incomplete }
    assert.deepEqual(await listPairs(owner, signal), { pairs: [first, third], incomplete: true })
  }
  const corrupt = { ...second, version: '' }
  for (const bad of [[null], [corrupt], [second, second], [second, corrupt], [corrupt, second],
    [{ ...second, terms: { ...second.terms, pages: [] } }],
    [{ ...second, terms: { ...second.terms, owner: third.terms.agent } }]]) {
    body = { pairs: [first, ...bad, third], incomplete: false }
    assert.deepEqual(await listPairs(owner, signal), { pairs: [first, third], incomplete: true })
  }
  body = { pairs: [corrupt], incomplete: false }
  assert.deepEqual(await listPairs(owner, signal), { pairs: [], incomplete: true })
  body = { pairs: [{ ...first, lastUsed: 'invalid' }], incomplete: false }
  assert.deepEqual(await listPairs(owner, signal), { pairs: [first], incomplete: true })
})

test('invalid proposals and aborted sessions refuse before sending', async t => {
  const fetch = t.mock.method(globalThis, 'fetch', async () => { throw Error('unexpected request') })
  for (const pages of [undefined, [], [''], ['a', 'a'], ['a/b'], ['a', 'b', 'c', 'd', 'e', 'f', 'g'], 'all']) {
    assert.throws(() => policy(pages))
  }
  assert.equal(policy('whole'), 'whole')
  assert.equal(policy(['a', 'b', 'c', 'd', 'e', 'f']).length, 6)
  const pin = proposal(first.terms)
  for (const change of [{ expires: 1 }, { expires: pin.expires + 14 * 86400 }, { agent: owner.did },
    { client: first.terms.client.replace('10485', '49152') }, { skey: 'other' }, { jkt: 'bad' }, { pages: [] }]) {
    await assert.rejects(review(owner, signal, { ...pin, ...change }))
  }
  await assert.rejects(listPairs(owner, AbortSignal.abort()))
  assert.equal(fetch.mock.callCount(), 0)
})

test('a closed owner session cannot finish a delayed review or submit it as a different owner', async t => {
  const ctrl = new AbortController()
  const mock = t.mock.method(globalThis, 'fetch', async () => {
    ctrl.abort()
    return Response.json(response)
  })
  await assert.rejects(review(owner, ctrl.signal, second))
  const other = { ...owner, did: first.terms.agent }
  await assert.rejects(review(other, signal, second))
  assert.equal(mock.mock.callCount(), 1)
})

test('an expired row remains individually withdrawable, but cannot authorize new reads', async t => {
  const expired = { ...first, terms: { ...first.terms, expires: 1 } }
  const calls: string[] = []
  t.mock.method(globalThis, 'fetch', async (_url: string, init: RequestInit) => {
    const { action } = JSON.parse(String(init.body))
    calls.push(action)
    return action === 'review-current' ? Response.json({ ...expired, csrf, access }) : new Response(null, { status: 204 })
  })
  await assert.rejects(review(owner, signal, proposal(expired.terms)))
  await decide(owner, signal, await review(owner, signal, expired))
  assert.deepEqual(calls, ['review-current', 'revoke'])
})

test('client deadline stays exact across review delays and accepts only canonical seconds or UTC', t => {
  const epoch = 1800000000
  const clock = t.mock.method(Date, 'now', () => epoch * 1000)
  const deadline = epoch + 14 * 86400
  assert.equal(exactExpiry(String(deadline)), deadline)
  clock.mock.mockImplementation(() => (epoch + 87) * 1000)
  assert.equal(exactExpiry(new Date(deadline * 1000).toISOString()), deadline)
  assert.equal(exactExpiry(String(deadline)), deadline)
  for (const value of [String(epoch + 87), String(deadline + 88), String(deadline * 1000),
    deadline + '.5', ' ' + deadline, '0' + deadline, '1.8e9', '', new Date(deadline * 1000 + 1).toISOString()])
    assert.throws(() => exactExpiry(value))
})

test('paste accepts only the original fingerprint or exact trusted client grouping', () => {
  const raw = 'aA0_-Zz9'.repeat(5) + 'b-Q'
  const grouped = 'aA0_ -Zz9 '.repeat(5) + 'b-Q'
  assert.equal(pastedFingerprint(grouped), raw)
  assert.equal(pastedFingerprint(raw), raw)
  for (const input of [grouped.slice(0, 43), grouped + 'a', grouped.replace(' ', '  '),
    grouped.replace(' ', '\t'), raw + ' ', raw.slice(1)]) assert.throws(() => pastedFingerprint(input))
})

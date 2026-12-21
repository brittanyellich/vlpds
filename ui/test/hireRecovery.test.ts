import assert from 'node:assert/strict'
import { test } from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import {
  listUnfinished, parseUnfinished, recheck, rememberOperation,
  type ReadCall, type Rechecked, type UnfinishedOperation,
} from '../src/lib/hireRecovery.ts'
import { advice, handleMismatch, HireRecovery } from '../src/pages/account/HireRecovery.ts'

const OWNER = 'did:plc:testowneraaaaaaaaaaaaaaaa'
const OTHER = 'did:plc:testownerbbbbbbbbbbbbbbbb'
const AGENT = 'did:plc:testagentcccccccccccccccc'

const journals: Record<string, Record<string, Rechecked>> = {
  [OWNER]: {
    held: { operationId: 'held', handle: 'held.test', status: 'reserved' },
    busy: { operationId: 'busy', handle: 'busy.test', status: 'pending' },
    unsure: { operationId: 'unsure', handle: 'unsure.test', status: 'needsReconciliation' },
  },
  [OTHER]: { theirs: { operationId: 'theirs', handle: 'theirs.test', status: 'reserved' } },
}

/** A fake owner-scoped server that logs every request. */
function fakeServer(owner: string, override?: Partial<Record<string, Rechecked>>) {
  const log: string[] = []
  const call = (async (method: string, params?: Record<string, string>) => {
    log.push(params ? `${method}?${new URLSearchParams(params)}` : method)
    const rows = journals[owner]
    if (method === 'vlpds.agent.listUnfinishedProvisioning') {
      return { operations: Object.values(rows).map(({ operationId, handle, status }) => ({ operationId, handle, status })) }
    }
    if (method === 'vlpds.agent.getProvisioningStatus') {
      const id = params?.operationId ?? ''
      const row = override?.[id] ?? rows[id]
      if (!row) throw new Error('AgentReservationNotFound')
      return row
    }
    throw new Error(`unexpected ${method}`)
  }) as ReadCall
  return { call, log }
}

function memoryStorage() {
  const items = new Map<string, string>()
  return { items, setItem: (k: string, v: string) => void items.set(k, v) }
}

test('tab loss: list, select and only a status recheck is sent', async () => {
  const { call, log } = fakeServer(OWNER, { held: { operationId: 'held', handle: 'held.test', status: 'ready', did: AGENT } })
  const listed = await listUnfinished(call)
  assert.deepEqual(listed.map(op => op.operationId), ['held', 'busy', 'unsure'])
  const result = await recheck(call, listed, 'held')
  assert.equal(result.status, 'ready')
  assert.deepEqual(log, ['vlpds.agent.listUnfinishedProvisioning', 'vlpds.agent.getProvisioningStatus?operationId=held'])
  assert.ok(!log.some(entry => entry.includes('provision?') || entry === 'vlpds.agent.provision'))
})

test('another owner’s operation never appears and cannot be rechecked', async () => {
  const { call, log } = fakeServer(OWNER)
  const listed = await listUnfinished(call)
  assert.ok(!listed.some(op => op.operationId === 'theirs'))
  await assert.rejects(recheck(call, listed, 'theirs'), /not one of your unfinished signups/)
  assert.deepEqual(log, ['vlpds.agent.listUnfinishedProvisioning'])
  // A status answer for some other operation is refused, not shown.
  const swapped = fakeServer(OWNER, { held: { operationId: 'theirs', handle: 'theirs.test', status: 'ready', did: AGENT } })
  await assert.rejects(recheck(swapped.call, listed, 'held'), /did not match/)
})

test('the list accepts only unfinished, minimal, well-formed rows', () => {
  const parsed = parseUnfinished({ operations: [
    { operationId: 'ok1', handle: 'a.test', status: 'pending', did: AGENT, email: 'x@example.test' },
    { operationId: 'done', handle: 'b.test', status: 'ready', did: AGENT },
    { operationId: 'bad-id!', handle: 'c.test', status: 'reserved' },
    null,
  ] })
  assert.deepEqual(parsed, [{ operationId: 'ok1', handle: 'a.test', status: 'pending' }])
  assert.deepEqual(parseUnfinished(null), [])
})

test('pending, uncertain and needsReconciliation are paused, never retried or posted', async () => {
  for (const id of ['busy', 'unsure']) {
    const { call, log } = fakeServer(OWNER)
    const listed = await listUnfinished(call)
    const result = await recheck(call, listed, id)
    const guide = advice(result.status)
    assert.equal(guide.kind, 'warn')
    assert.equal(guide.resumable, false)
    assert.match(guide.text, /Pause/)
    assert.equal(log.length, 2)
    assert.ok(!log.some(entry => /vlpds\.agent\.provision(\?|$)/.test(entry)))
    const html = renderToStaticMarkup(createElement(HireRecovery, { operations: listed, selected: id, rechecked: result }))
    assert.match(html, /Pause/)
    assert.doesNotMatch(html, /Resume/)
    assert.doesNotMatch(html, /type="submit"/)
  }
})

test('a changed handle shows the mismatch and offers no resume', () => {
  const listed: UnfinishedOperation[] = [{ operationId: 'held', handle: 'held.test', status: 'reserved' }]
  const rechecked: Rechecked = { ...listed[0] }
  assert.equal(handleMismatch('held.test', listed[0]), null)
  assert.equal(handleMismatch('', listed[0]), null)
  const html = renderToStaticMarkup(createElement(HireRecovery, { operations: listed, selected: 'held', rechecked, typedHandle: 'other.test' }))
  assert.match(html, /You entered other\.test, but this operation is for held\.test/)
  assert.doesNotMatch(html, /Resume/)
  const same = renderToStaticMarkup(createElement(HireRecovery, { operations: listed, selected: 'held', rechecked, typedHandle: 'held.test' }))
  assert.match(same, /Resume held\.test/)
})

test('resuming stores only the operation reference, never signup secrets', () => {
  const storage = memoryStorage()
  const leaky = { operationId: 'held', handle: 'held.test', status: 'reserved', email: 'a@example.test', password: 'hunter2', inviteCode: 'inv-test' }
  rememberOperation(storage, `vlpds.agent.provision.${OWNER}`, leaky)
  const stored = [...storage.items.values()].join('')
  assert.deepEqual(JSON.parse(stored), { operationId: 'held', handle: 'held.test' })
  for (const secret of ['a@example.test', 'hunter2', 'inv-test', 'password', 'email', 'invite']) assert.ok(!stored.includes(secret))
})

test('the recovery view never renders a signup form or secret fields', () => {
  const html = renderToStaticMarkup(createElement(HireRecovery, { operations: [{ operationId: 'held', handle: 'held.test', status: 'reserved' }] }))
  assert.doesNotMatch(html, /<form|type="password"|type="email"|name="invite/)
  assert.equal(renderToStaticMarkup(createElement(HireRecovery, { operations: [] })), '')
})

import assert from 'node:assert/strict'
import { test } from 'node:test'
import { Client } from '@modelcontextprotocol/sdk/client/index.js'
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js'
import { accessTool } from './access-tool.mjs'

const actor = 'did:plc:aaaaaaaaaaaaaaaaaaaaaaaa'
const owner = 'did:plc:bbbbbbbbbbbbbbbbbbbbbbbb'
const space = 'at:space/' + owner + '/social.crate.experimental.documents/one'
const row = { space, invitation: 'pending', listing: 'observed', writeReported: true }
const snapshot = { actor, observedAt: 1000, crates: [row] }
const name = 'preview_crate_access'

async function fixture(t, data = snapshot) {
  let now = 1000
  const server = accessTool(data, () => now)
  const client = new Client({ name: 'fixture', version: '1' })
  const [a, b] = InMemoryTransport.createLinkedPair()
  await server.connect(b)
  await client.connect(a)
  t.after(() => client.close())
  const call = args => client.callTool({ name, arguments: args })
  const read = async args => JSON.parse((await call(args)).content[0].text)
  return { client, call, read, advance: () => { now += 900000 } }
}

test('invitation, reported writes and observed listings stay independent', async t => {
  const { client, read } = await fixture(t)
  const tools = (await client.listTools()).tools
  assert.deepEqual(tools.map(x => x.name), [name])
  assert.equal(tools[0].annotations.readOnlyHint, true)
  assert.equal(JSON.stringify(tools).includes(owner), false)
  const report = await read({})
  assert.equal(report.actor, actor)
  assert.deepEqual(report.crates, [{ ...row, authority: owner }])
  for (const action of ['read', 'contribute'])
    assert.match((await read({ space, action })).next, /Reconcile/)
  assert.match((await read({ space, action: 'remove' })).next, /Review membership/)
})

test('reject caller-selected accounts, unknown Spaces and partial or write requests', async t => {
  const { call } = await fixture(t)
  for (const args of [{ actor }, { space }, { action: 'read' }, { space, action: 'invite' },
    { space: space + '2', action: 'read' }, { space, action: 'remove', apply: true }])
    assert.equal((await call(args)).isError, true)
})

test('reject mixed, future, duplicate and malformed snapshots', () => {
  for (const data of [{ ...snapshot, observedAt: 1001 }, { ...snapshot, crates: [row, row] },
    ...[{ actor: owner }, { members: [] }, { space: space + '/extra' }, { writeReported: 'yes' },
      { invitation: 'member' }].map(diff => ({ ...snapshot, crates: [{ ...row, ...diff }] }))])
    assert.throws(() => accessTool(data, () => 1000))
})

test('accepted invite is insufficient when listing failed and stale hints require refresh', async t => {
  const { read, advance } = await fixture(t, { ...snapshot, crates: [{ ...row, listing: 'denied', invitation: 'accepted' }] })
  const args = { space, action: 'contribute' }
  assert.match((await read(args)).next, /Verify access/)
  advance()
  assert.equal((await read({})).stale, true)
  assert.match((await read(args)).next, /Refresh/)
})

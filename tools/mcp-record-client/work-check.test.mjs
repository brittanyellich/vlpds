import assert from 'node:assert/strict'
import { test } from 'node:test'
import { cidForLex } from '@atproto/lex-cbor'
import { compare, plan, workPlan } from './space-check.mjs'

const did = 'did:plc:aaaaaaaaaaaaaaaaaaaaaaaa'
const owner = 'did:plc:bbbbbbbbbbbbbbbbbbbbbbbb'
const base = 'https://pds.example'
const board = 'demo-board'
const task = { $type: 'social.crate.planner.task', title: 'private', status: 'open' }
const change = { $type: 'social.crate.projects.event', event: { board, change: { revision: 7 } } }

async function fixture(app, value, rkey) {
  const space = app === 'planner' ? 'at:space/' + did + '/social.crate.planner.notebook/self'
    : 'at:space/' + owner + '/social.crate.projects.boardSpace/one'
  const uri = [space, did, value.$type, rkey].join('/')
  const cid = String(await cidForLex(value))
  const input = { app, base, did, board, space, records: [{ uri, cid }] }
  const check = workPlan(input)
  const session = {
    getTokenInfo: () => ({ sub: did, iss: base, aud: base, scope: check.scope }),
    fetchHandler(path, options) {
      assert.deepEqual(options, { method: 'GET', redirect: 'error' })
      const url = new URL(path, base)
      assert.equal(url.pathname, '/xrpc/com.atproto.space.getRecord')
      assert.deepEqual(Object.fromEntries(url.searchParams), { space, repo: did, collection: value.$type, rkey })
      return Response.json({ uri, cid, value })
    }
  }
  return { check, input, session }
}

for (const [app, value, key] of [['planner', task, '3jzfcijpj2z2a'], ['projects', change, 'demo-board-7']]) {
  test(app + ' verifies only pinned self-authored records', async () => {
    const { check, input, session } = await fixture(app, value, key)
    assert.ok(check.scope.endsWith('&action=read_self'))
    assert.equal(await compare(session, check), 1)
    assert.throws(() => plan(input))
    const [{ uri, cid }] = input.records
    for (const other of [uri.replace('/' + did + '/' + value.$type, '/' + owner + '/' + value.$type),
      uri.replace(value.$type, 'social.crate.planner.letter'), uri + '?x', uri.replace(key, 'catalog')]) {
      assert.throws(() => workPlan({ ...input, records: [{ uri: other, cid }] }))
    }
    await assert.rejects(compare({ getTokenInfo: () => ({ ...session.getTokenInfo(),
      scope: check.scope.replace('read_self', 'read') }) }, check), /Unexpected grant/)
  })
}

test('refuse a different personal notebook and missing Space key', async () => {
  const { input } = await fixture('planner', task, '3jzfcijpj2z2a')
  assert.throws(() => workPlan({ ...input, space: input.space.replace(did, owner) }), /personal/)
  assert.throws(() => workPlan({ ...input, space: input.space.slice(0, -5) }), /named Space/)
})

test('reject another board or revision even when the event CID matches', async () => {
  for (const event of [{ board: 'other', change: { revision: 7 } }, { board, change: { revision: 8 } }]) {
    const { check, input, session } = await fixture('projects', { ...change, event }, 'demo-board-7')
    assert.throws(() => workPlan({ ...input, board: 'other' }))
    await assert.rejects(compare(session, check), /Unexpected event revision/)
  }
})

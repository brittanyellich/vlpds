import assert from 'node:assert/strict'
import { test } from 'node:test'
import { cidForLex } from '@atproto/lex-cbor'
import { compare, plan } from './space-check.mjs'

const base = 'https://pds.example'
const did = 'did:plc:aaaaaaaaaaaaaaaaaaaaaaaa'
const owner = 'did:plc:bbbbbbbbbbbbbbbbbbbbbbbb'
const space = 'at:space/' + owner + '/social.crate.experimental.documents/one'
const value = { $type: 'social.crate.experimental.document', text: 'private fixture' }
const uri = space + '/' + did + '/' + value.$type + '/3jzfcijpj2z2a'
const cid = String(await cidForLex(value))
const input = { base, did, space, records: [{ uri, cid }] }
const check = plan(input)
const info = { sub: did, iss: base, aud: base + '/', scope: check.scope }

test('only a named Space and own document URIs can enter the request plan', () => {
  assert.equal(check.scope, 'atproto space:social.crate.experimental.documents?authority=' + owner + '&skey=one&action=read_self')
  for (const key of ['*', 'one&action=create', 'one/other', '']) {
    assert.throws(() => plan({ ...input, space: space.replace('/one', '/' + key) }))
  }
  for (const other of [uri.replace(did, owner), uri.replace('/one/', '/two/'), uri + '?repo=other']) {
    assert.throws(() => plan({ ...input, records: [{ uri: other, cid }] }))
  }
  assert.throws(() => plan({ ...input, records: [...input.records, ...input.records] }))
})

test('refuse broad, expired or unrelated grants before sending a read', async () => {
  for (const diff of [{ scope: check.scope.replace('read_self', 'read') }, { scope: check.scope + ' transition:generic' },
    { sub: owner }, { aud: 'https://other.example' }, { expired: true }]) {
    await assert.rejects(compare({ getTokenInfo: async () => ({ ...info, ...diff }) }, check), /Unexpected grant/)
  }
})

test('verify actual content, URI and CID and return just the count', async () => {
  const run = override => compare({
    getTokenInfo: async () => info,
    fetchHandler: async (path, init) => {
      assert.deepEqual(init, { method: 'GET', redirect: 'error' })
      const url = new URL(path, base)
      assert.equal(url.pathname, '/xrpc/com.atproto.space.getRecord')
      assert.equal(url.searchParams.get('repo'), did)
      assert.equal(url.searchParams.get('space'), space)
      return Response.json({ uri, cid, value, ...override })
    },
  }, check)
  assert.equal(await run({}), 1)
  for (const diff of [{ uri: uri + 'x' }, { cid: 'wrong' }, { value: { ...value, text: 'changed' } }])
    await assert.rejects(run(diff), /Record mismatch/)
})

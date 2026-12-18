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

import { Client } from '@modelcontextprotocol/sdk/client/index.js'
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js'
import { spaceTool } from './space-tool.mjs'

test('MCP checks the pinned snapshot once, waits for sign-out and returns only a count', async () => {
  const approved = Promise.withResolvers()
  const finished = Promise.withResolvers()
  const link = 'http://127.0.0.1:45678/00000000-0000-0000-0000-000000000000'
  let starts = 0
  const server = spaceTool(input, async (origin, account, requested, limited, use, signal, ready) => {
    starts++
    assert.deepEqual([origin, account, requested], [base, did, check.scope])
    ready(link)
    await approved.promise
    await use({ getTokenInfo: async () => info, fetchHandler: async () => Response.json({ uri, cid, value }) })
    await finished.promise
  })
  const [a,b] = InMemoryTransport.createLinkedPair()
  const client = new Client({name:'fixture',version:'1'})
  try {
    await server.connect(b)
    await client.connect(a)
    const name = 'verify_own_documents'
    assert.deepEqual((await client.listTools()).tools.map(t => t.name), [name])
    for (const request of [{name:'create_record'}, {name,arguments:{space:'other'}}, {name,arguments:{records:[]}}]) {
      assert.equal((await client.callTool(request)).isError, true)
    }
    assert.equal(starts, 0)
    const run = async () => (await client.callTool({name})).content[0].text
    assert.deepEqual(await Promise.all([run(),run()]), Array(2).fill('Approve reading your own records in the configured Space locally, then retry: ' + link))
    approved.resolve()
    await new Promise(resolve => setImmediate(resolve))
    assert.match(await run(), /Checking/)
    finished.resolve()
    await new Promise(resolve => setImmediate(resolve))
    assert.equal(await run(), 'Verified document CIDs: 1')
    assert.equal(starts, 1)
  } finally {
    await client.close()
    await server.close()
  }
})

import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js'
import { fileURLToPath } from 'node:url'

test('stdio discovery exposes no snapshot or write tool and makes no login request', async () => {
  const client = new Client({name:'fixture',version:'1'})
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [fileURLToPath(new URL('./space-tool.mjs', import.meta.url))],
    env: { VLPDS_SPACE_SNAPSHOT: JSON.stringify(input) },
  })
  try {
    await client.connect(transport)
    const listing = await client.listTools()
    assert.deepEqual(listing.tools.map(t => t.name), ['verify_own_documents'])
    for (const field of [did, owner, cid, space]) assert.ok(!JSON.stringify(listing).includes(field))
    assert.equal((await client.callTool({name:'verify_own_documents',arguments:{repo:owner}})).isError, true)
  } finally {
    await client.close()
  }
})

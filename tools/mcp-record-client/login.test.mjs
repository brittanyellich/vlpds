import { test } from 'node:test'
import assert from 'node:assert/strict'
import { boundedFetch, loopback, verify } from './login.mjs'

const base = 'https://pds.example'
const did = 'did:plc:aaaaaaaaaaaaaaaaaaaaaaaa'
const record = { uri: 'at://' + did + '/app.bsky.actor.profile/self', cid: 'test-cid', value: { displayName: 'Fixture' } }
const grant = { sub: did, iss: base, aud: base + '/', scope: 'atproto' }

test('client requests only identity with a loopback callback', () => {
  const cb = 'http://127.0.0.1:34567/callback'
  const client = loopback(cb)
  assert.deepEqual(client.clientMetadata.redirect_uris, [cb])
  assert.equal(client.clientMetadata.scope, 'atproto')
  assert.equal(client.clientMetadata.dpop_bound_access_tokens, true)
})

test('reject a different subject, issuer, audience, expired or wider grant before transport', async () => {
  for (const diff of [{sub:'other'}, {iss:'other'}, {aud:'other'}, {expired:true}, {scope:'atproto transition:generic'}]) {
    await assert.rejects(verify({getTokenInfo: async () => ({ ...grant, ...diff })}, base, did), /Unexpected grant/)
  }
})

function fixture(names) {
  const calls = []
  return {
    calls,
    getTokenInfo: async () => grant,
    async fetchHandler(path, init) {
      assert.equal(path, '/mcp')
      assert.equal(init.redirect, 'error')
      const { method, id, params } = JSON.parse(init.body)
      calls.push(method)
      if (method === 'notifications/initialized') return new Response(null, { status: 202 })
      let result
      if (method === 'initialize') result = { protocolVersion: '2025-11-25', capabilities: { tools: {} }, serverInfo: { name: 'fixture', version: '1' } }
      else if (method === 'tools/list') result = { tools: names.map(name => ({ name, inputSchema: { type: 'object' } })) }
      else {
        assert.equal(method, 'tools/call')
        assert.equal(params.name, 'get_record')
        assert.deepEqual(params.arguments, { collection: 'app.bsky.actor.profile', rkey: 'self' })
        result = { content: [], structuredContent: record }
      }
      return Response.json({ jsonrpc: '2.0', id, result })
    },
  }
}
test('refuse unexpected tools before any call', async () => {
  const session = fixture(['get_record', 'create_record'])
  await assert.rejects(verify(session, base, did), /Unexpected tool surface/)
  assert.ok(!session.calls.includes('tools/call'))
})
test('compare the public identity record and reject a changed CID', async () => {
  await verify(fixture(['get_record']), base, did, async url => {
    assert.equal(url.origin, base)
    assert.equal(url.searchParams.get('repo'), did)
    return Response.json(record)
  })
  await assert.rejects(verify(fixture(['get_record']), base, did, async () => Response.json({ ...record, cid: 'other' })), /Profile mismatch/)
})
test('bound OAuth destinations and decoded response size', async () => {
  const limited = boundedFetch(base, did, async req => {
    assert.equal(req.redirect, 'error')
    return new Response('x'.repeat(262145))
  })
  await assert.rejects(limited('https://elsewhere.example/'), /destination/)
  await assert.rejects(limited(base), /too large/)
})

import { bridge } from './bridge.mjs'
import { Client } from '@modelcontextprotocol/sdk/client/index.js'
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js'

test('host exposes only the bound public profile and refuses arguments, writes and error leakage', async () => {
  const [a, b] = InMemoryTransport.createLinkedPair()
  let reads = 0
  const server = bridge(async () => {
    if (++reads > 1) throw new Error('private-error-marker')
    return { ...record, value: { displayName: 'Fixture' } }
  })
  const client = new Client({ name: 'fixture', version: '1' })
  try {
    await server.connect(b)
    await client.connect(a)
    const name = 'read_agent_profile'
    assert.deepEqual((await client.listTools()).tools.map(t => t.name), [name])
    assert.equal((await client.callTool({name:'create_record'})).isError, true)
    assert.equal((await client.callTool({name, arguments:{repo:'other'}})).isError, true)
    assert.equal(reads, 0)
    const result = await client.callTool({name})
    assert.equal(JSON.parse(result.content[0].text).value.displayName, 'Fixture')
    const failure = await client.callTool({name})
    assert.equal(failure.isError, true)
    assert.doesNotMatch(JSON.stringify(failure), /private-error-marker/)
  } finally {
    await client.close()
    await server.close()
  }
})
test('reject different profile content even with the expected CID field', async () => {
  await assert.rejects(verify(fixture(['get_record']), base, did,
    async () => Response.json({ ...record, value: {displayName:'Changed'} })), /Profile mismatch/)
})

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

function fixture(names, isError = false) {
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
        result = { content: [], structuredContent: record, isError }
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

import { sessionReader } from './login.mjs'
const localLink = 'http://127.0.0.1:30123/00000000-0000-0000-0000-000000000000'
test('lazy login shares one prompt, reuses the grant and signs out on close', async () => {
  let attempts = 0, signedOut = 0
  const approved = Promise.withResolvers()
  const session = sessionReader(async (use, signal, ready) => {
    attempts++
    ready(localLink)
    await approved.promise
    try { await use(async () => record) } finally { signedOut++ }
  })
  assert.equal(attempts, 0)
  assert.deepEqual(await Promise.all([session.read(), session.read()]), [{link:localLink},{link:localLink}])
  approved.resolve()
  await new Promise(resolve => setImmediate(resolve))
  assert.deepEqual(await session.read(), record)
  assert.deepEqual(await session.read(), record)
  assert.equal(attempts, 1)
  await session.close()
  assert.equal(signedOut, 1)
})
test('failed login can be retried and no remote authorization URL escapes', async () => {
  let attempts = 0
  const session = sessionReader(async (use, signal, ready) => {
    attempts++
    ready('https://pds.example/oauth/authorize?state=private')
  })
  assert.equal(await session.read(), null)
  assert.equal(await session.read(), null)
  assert.equal(attempts, 2)
})
test('host shutdown cancels pending approval', async () => {
  const session = sessionReader(async (use, signal, ready) => {
    ready(localLink)
    await new Promise(resolve => signal.addEventListener('abort', resolve, { once: true }))
  })
  assert.deepEqual(await session.read(), {link:localLink})
  await session.close()
})

test('renew the running profile session before validating the grant, never widen it', async () => {
  const session = fixture(['get_record'])
  let current = grant
  let expired = false
  let renewals = 0
  session.getTokenInfo = async mode => {
    if (expired && mode === 'auto') {
      renewals++
      expired = false
    }
    return { ...current, expired }
  }
  const read = () => verify(session, base, did, async () => Response.json(record))
  await read()
  expired = true
  await read()
  assert.equal(renewals, 1)
  const before = session.calls.length
  expired = true
  current = { ...grant, scope: 'atproto transition:generic' }
  await assert.rejects(read(), /Unexpected grant/)
  assert.equal(session.calls.length, before)
})

test('profile outages preserve approval but each retry validates again and a denial ends it', async () => {
  let attempts = 0, reads = 0, signedOut = 0
  const session = sessionReader(async (use, signal, ready) => {
    attempts++
    ready(localLink)
    try {
      await use(() => {
        reads++
        const client = fixture(['get_record'])
        if (reads === 2) client.fetchHandler = async () => new Response('private', { status: 503 })
        if (reads === 3) return verify(client, base, did, boundedFetch(base, did, async () => {
          throw new TypeError('fetch failed', { cause: { code: 'ECONNRESET' } })
        }))
        return verify(client, base, did, async () => {
          if (reads === 1) return new Response(null, { status: 429 })
          if (reads === 5) return new Response(null, { status: 403 })
          return Response.json(record)
        })
      })
    } finally { signedOut++ }
  })
  try {
    assert.deepEqual(await session.read(), { link: localLink })
    await new Promise(resolve => setImmediate(resolve))
    await assert.rejects(session.read(), /Profile unavailable/)
    await assert.rejects(session.read(), /Profile unavailable/)
    assert.deepEqual(await session.read(), record)
    assert.equal(attempts, 1)
    assert.equal(signedOut, 0)
    await assert.rejects(session.read(), /Session ended/)
    assert.equal(signedOut, 1)
    assert.deepEqual(await session.read(), { link: localLink })
    assert.equal(attempts, 2)
  } finally { await session.close() }
})

test('large transient read errors preserve status without consuming the page', async () => {
  for (const status of [429, 503]) {
    const limited = boundedFetch(base, did, async () => new Response('x'.repeat(262145), { status }))
    for (const path of ['/mcp', '/xrpc/com.atproto.repo.getRecord']) {
      const response = await limited(base + path)
      assert.equal(response.status, status)
      assert.equal(response.body, null)
    }
    await assert.rejects(limited(base + '/oauth/token'), /too large/)
  }
})

test('public transport exception excludes token requests and TLS errors', async () => {
  for (const [path, code] of [['/oauth/token', 'ECONNRESET'], ['/xrpc/com.atproto.repo.getRecord', 'CERT_HAS_EXPIRED']]) {
    const failure = new TypeError('fetch failed', { cause: { code } })
    const send = boundedFetch(base, did, async () => { throw failure })
    await assert.rejects(send(base + path), error => error === failure)
  }
})

test('a denied tool result wins before a public outage can mask it', async () => {
  let called = false
  await assert.rejects(verify(fixture(['get_record'], true), base, did, async () => {
    called = true
    return new Response(null, { status: 503 })
  }), /Profile mismatch/)
  assert.equal(called, false)
})

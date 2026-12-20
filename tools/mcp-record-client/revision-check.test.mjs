import { test } from 'node:test'
import assert from 'node:assert/strict'
import { loopback, boundedFetch } from './login.mjs'
import { target, verifyRevision } from './revision-check.mjs'

const base = 'https://pds.example'
const did = 'did:plc:aaaaaaaaaaaaaaaaaaaaaaaa'
const space = 'at:space/' + did + '/social.crate.experimental.documents/one'
const rkey = '3jzfcijpj2z2a'
const uri = space + '/' + did + '/social.crate.experimental.document/' + rkey
const cid = 'bafy' + 'a'.repeat(55)
const input = { base, did, space, records: [{ uri, cid }] }
const check = target(input)
const { scope } = check
const name = 'get_own_document_cid'
const callback = 'http://127.0.0.1:34567/callback'

test('pin one self-owned target and exact grant before consent', () => {
  assert.equal(scope, 'atproto space:social.crate.experimental.documents?authority=' + did + '&skey=one&action=read_self')
  const foreign = space.replace(did, 'did:plc:' + 'b'.repeat(24))
  for (const changes of [{ base: base + '/mcp' }, { space: foreign, records: [{ uri: uri.replace(space, foreign), cid }] },
    { records: [...input.records, { uri: uri.slice(0, -1) + 'b', cid }] }, { records: [{ uri, cid: '*' }] }])
    assert.throws(() => target({ ...input, ...changes }))
})

function fixture() {
  const calls = []
  const info = { sub: did, iss: base, aud: base, expired: false, scope }
  return {
    calls, info, getTokenInfo: async () => info,
    tools: [{ name, inputSchema: { type: 'object' } }],
    reply: { structuredContent: { cid }, content: [{ type: 'text', text: cid }] },
    async fetchHandler(path, init) {
      assert.equal(path, '/mcp')
      assert.equal(init.redirect, 'error')
      const { id, method, params } = JSON.parse(init.body)
      calls.push(method)
      if (method === 'notifications/initialized') return new Response(null, { status: 202 })
      let result
      if (method === 'initialize') result = { protocolVersion: '2025-11-25', capabilities: { tools: {} }, serverInfo: { name: 'fixture', version: '1' } }
      else if (method === 'tools/list') result = { tools: this.tools }
      else {
        assert.equal(method, 'tools/call')
        assert.deepEqual(params.arguments, { rkey })
        assert.equal(params.name, name)
        result = this.reply
      }
      return Response.json({ jsonrpc: '2.0', id, result })
    },
  }
}

test('only the pinned tool and matching CID pass, without returning private data', async () => {
  assert.equal(await verifyRevision(fixture(), check), undefined)
  const s = fixture()
  s.tools.push({ name: 'write', inputSchema: { type: 'object' } })
  await assert.rejects(verifyRevision(s, check), /tool surface/)
  assert.ok(!s.calls.includes('tools/call'))
  for (const extra of [{ cid: 'other' }, { cid, value: 'private' }]) {
    const session = fixture()
    session.reply.structuredContent = extra
    await assert.rejects(verifyRevision(session, check), /Revision mismatch/)
  }
})

test('refuse changed grant before I/O and after SDK rotation', async () => {
  for (const change of [{ scope: scope + ' transition:generic' }, { scope: scope.replace('one', 'two') },
    { sub: 'other' }, { expired: true }, { aud: 'other' }, { iss: 'other' }]) {
    const s = fixture()
    Object.assign(s.info, change)
    await assert.rejects(verifyRevision(s, check))
    assert.equal(s.calls.length, 0)
  }
  const s = fixture()
  const send = s.fetchHandler.bind(s)
  s.fetchHandler = async (...args) => {
    const response = await send(...args)
    s.info.scope = 'atproto'
    return response
  }
  await assert.rejects(verifyRevision(s, check))
  assert.deepEqual(s.calls, ['initialize'])
})

test('SDK consent, refresh rotation, independent restart and revoke use synthetic endpoints only', async () => {
  let state
  let generation = 0
  let revoked = false
  const mcp = fixture()
  const limited = boundedFetch(base, did, async req => {
    const url = new URL(req.url)
    if (url.origin === 'https://plc.directory') return Response.json({
      id: did, alsoKnownAs: ['at://reader.example'],
      service: [{ id: '#atproto_pds', type: 'AtprotoPersonalDataServer', serviceEndpoint: base }],
    })
    if (url.pathname === '/.well-known/oauth-protected-resource')
      return Response.json({ resource: base, authorization_servers: [base] })
    if (url.pathname === '/.well-known/oauth-authorization-server') return Response.json({
      issuer: base, authorization_endpoint: base + '/authorize', token_endpoint: base + '/token',
      pushed_authorization_request_endpoint: base + '/par', revocation_endpoint: base + '/revoke',
      response_types_supported: ['code'], grant_types_supported: ['authorization_code', 'refresh_token'],
      token_endpoint_auth_methods_supported: ['none'], code_challenge_methods_supported: ['S256'],
      dpop_signing_alg_values_supported: ['ES256'], authorization_response_iss_parameter_supported: true,
      require_pushed_authorization_requests: true, client_id_metadata_document_supported: true,
    })
    assert.ok(req.headers.has('dpop'))
    if (url.pathname === '/mcp') {
      assert.equal(req.headers.get('authorization'), 'DPoP access-' + generation)
      if (revoked) return new Response(null, { status: 401 })
      return mcp.fetchHandler('/mcp', { redirect: req.redirect, body: await req.text() })
    }
    const form = new URLSearchParams(await req.text())
    if (url.pathname === '/par') {
      assert.equal(form.get('scope'), scope)
      assert.equal(form.get('redirect_uri'), callback)
      state = form.get('state')
      return Response.json({ request_uri: 'urn:ietf:params:oauth:request_uri:fixture', expires_in: 90 }, { status: 201 })
    }
    if (url.pathname === '/revoke') {
      assert.equal(form.get('token'), 'access-' + generation)
      revoked = true
      return Response.json({})
    }
    assert.equal(url.pathname, '/token')
    if (generation) assert.equal(form.get('refresh_token'), 'refresh-' + generation)
    else assert.ok(form.get('code_verifier'))
    generation++
    return Response.json({ sub: did, token_type: 'DPoP', scope, expires_in: 3600,
      access_token: 'access-' + generation, refresh_token: 'refresh-' + generation })
  })
  const client = loopback(callback, limited, scope)
  const auth = await client.authorize(did, { scope })
  assert.equal(auth.origin, base)
  const params = new URLSearchParams({ state, iss: base, code: 'fixture' })
  const { session } = await client.callback(params)
  await assert.rejects(client.callback(params))
  await verifyRevision(session, check)
  await assert.rejects(loopback(callback, limited, scope).restore(did))
  await session.getTokenInfo(true)
  await session.getTokenInfo(true)
  assert.equal(generation, 3)
  await verifyRevision(session, check)
  // Simulate an owner disconnect while a locally unexpired token remains.
  revoked = true
  await assert.rejects(verifyRevision(session, check))
  revoked = false
  await session.signOut()
  assert.ok(revoked)
  await assert.rejects(client.restore(did))
  await assert.rejects(verifyRevision(session, check))
  assert.equal(mcp.calls.filter(method => method === 'tools/call').length, 2)
})

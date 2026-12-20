// Synthetic-only trial runner. No CLI, socket, persisted credentials or real fetch.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createHash, createPublicKey, verify } from 'node:crypto'
import { isDeepStrictEqual as equal } from 'node:util'
import { boundedFetch, loopback } from './login.mjs'

const base = 'https://pds.example'
const did = 'did:plc:' + 'a'.repeat(24)
const owner = 'did:plc:' + 'b'.repeat(24)
const author = 'did:plc:' + 'c'.repeat(24)
const cid = 'bafy' + 'a'.repeat(55)
const callback = 'http://127.0.0.1:34567/callback'
const marker = 'synthetic-private-canary'
const docs = 'social.crate.experimental.documents'
const doc = 'social.crate.experimental.document'
const cases = [
  ['read_own_document', docs, did, 'personal', doc, 'read_self', 'aaaaaaaaaaaaa', marker],
  ['read_shared_document', docs, owner, 'shared', doc, 'read', 'bbbbbbbbbbbbb', marker],
  ['read_room_message', 'chat.atagents.roomSpace', owner, 'room', 'chat.atagents.message', 'read', 'msg1', marker],
  ['read_own_project_revision', 'social.crate.projects.boardSpace', owner, 'board', 'social.crate.projects.event', 'read_self', 'demo-7', '7'],
  ['read_own_task_cid', 'social.crate.planner.notebook', did, 'self', 'social.crate.planner.task', 'read_self', '3222222222222', cid],
].map(([name, kind, authority, key, collection, action, rkey, expected]) => Object.freeze({
  name, expected,
  scope: `atproto space:${kind}?authority=${authority}&skey=${key}&collection=${collection}&action=${action}`,
  args: Object.freeze(name === 'read_room_message' ? { author, rkey, cid } : { rkey, cid }),
}))

// Independent server expectations. Do not derive these from the request cards.
const targets = new Map([
  ['read_own_document', [`atproto space:social.crate.experimental.documents?authority=${did}&skey=personal&collection=social.crate.experimental.document&action=read_self`, { rkey: 'aaaaaaaaaaaaa', cid }, marker]],
  ['read_shared_document', [`atproto space:social.crate.experimental.documents?authority=${owner}&skey=shared&collection=social.crate.experimental.document&action=read`, { rkey: 'bbbbbbbbbbbbb', cid }, marker]],
  ['read_room_message', [`atproto space:chat.atagents.roomSpace?authority=${owner}&skey=room&collection=chat.atagents.message&action=read`, { author, rkey: 'msg1', cid }, marker]],
  ['read_own_project_revision', [`atproto space:social.crate.projects.boardSpace?authority=${owner}&skey=board&collection=social.crate.projects.event&action=read_self`, { rkey: 'demo-7', cid }, '7']],
  ['read_own_task_cid', [`atproto space:social.crate.planner.notebook?authority=${did}&skey=self&collection=social.crate.planner.task&action=read_self`, { rkey: '3222222222222', cid }, cid]],
])

// The only selectable inputs are the five immutable fixture objects.
async function run(card, simulation, enabled = false) {
  if (enabled !== true || !cases.includes(card)) throw Error('Trial disabled')
  let session
  let matched = false
  try {
    session = await simulation.consent(card.scope)
    async function grant() {
      const info = await session.getTokenInfo(false)
      if (info.expired !== false || info.scope !== card.scope || info.sub !== did ||
          info.iss !== base || ![base, base + '/'].includes(info.aud)) throw Error()
    }
    async function rpc(id, method, params) {
      await grant()
      const response = await session.fetchHandler('/mcp', {
        method: 'POST', redirect: 'error', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id, method, params }),
      })
      await grant()
      if (id === undefined) {
        if (response.status !== 202) throw Error()
        return
      }
      if (response.status !== 200 || response.redirected ||
          response.headers.get('content-type')?.split(';')[0] !== 'application/json') throw Error()
      if (method === 'tools/call' && response.headers.get('cache-control') !== 'private, no-store') throw Error()
      const body = await response.json()
      if (!equal(body, { jsonrpc: '2.0', id, result: body.result })) throw Error()
      return body.result
    }
    const init = await rpc(1, 'initialize', {
      protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'offline-trial', version: '1' },
    })
    if (init.protocolVersion !== '2025-11-25' || !equal(init.capabilities, { tools: {} })) throw Error()
    await rpc(undefined, 'notifications/initialized', {})
    const list = await rpc(2, 'tools/list', {})
    if (!Array.isArray(list.tools) || list.tools.length !== 1 || list.tools[0].name !== card.name ||
        Object.hasOwn(list, 'nextCursor')) throw Error()
    const result = await rpc(3, 'tools/call', { name: card.name, arguments: card.args })
    matched = equal(result, { content: [{ type: 'text', text: card.expected }] })
  } catch {
    matched = false
  } finally {
    if (session) {
      try { await session.signOut() } catch { matched = false }
    }
  }
  if (!matched || !simulation.revoked) throw Error('Trial incomplete')
}

const hash = value => createHash('sha256').update(value).digest('base64url')
const decode = part => JSON.parse(Buffer.from(part, 'base64url'))

function fixture(card, fault = '') {
  const [scope, args, expected] = targets.get(card.name)
  let state, key
  const seen = new Set()
  const calls = []
  const f = {
    calls, revoked: false, tokenRequests: 0,
    async consent(scope) {
      const client = loopback(callback, limited, scope)
      const auth = await client.authorize(did, { scope })
      assert.equal(auth.origin, base)
      const { session } = await client.callback(new URLSearchParams({ state, iss: base, code: 'fixture' }))
      const info = session.getTokenInfo.bind(session)
      session.getTokenInfo = async refresh => {
        const token = await info(refresh)
        if (fault === 'changed' && calls.length) return { ...token, scope: 'atproto' }
        return { ...token, ...faults[fault] }
      }
      return session
    },
  }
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
    assert.equal(req.method, 'POST')
    assert.equal(req.redirect, 'error')
    const [h, p, sig] = req.headers.get('dpop').split('.')
    const { jwk, alg, typ } = decode(h)
    assert.equal(alg, 'ES256')
    assert.equal(typ, 'dpop+jwt')
    assert.ok(verify('sha256', Buffer.from(h + '.' + p), {
      key: createPublicKey({ key: jwk, format: 'jwk' }), dsaEncoding: 'ieee-p1363',
    }, Buffer.from(sig, 'base64url')))
    key ??= jwk
    assert.deepEqual(jwk, key)
    const proof = decode(p)
    assert.equal(proof.htm, 'POST')
    assert.equal(proof.htu, req.url)
    assert.ok(Number.isSafeInteger(proof.iat) && Math.abs(Date.now() / 1000 - proof.iat) < 60)
    assert.ok(proof.jti && !seen.has(proof.jti))
    seen.add(proof.jti)
    if (url.pathname === '/mcp') {
      assert.equal(req.url, base + '/mcp')
      assert.equal(req.headers.has("origin"), false)
      assert.equal(req.headers.get('authorization'), 'DPoP fixture-access')
      assert.equal(proof.ath, hash('fixture-access'))
      const { id, method, params } = await req.json()
      calls.push(method)
      if (f.revoked) return new Response(null, { status: 403 })
      if (method === 'notifications/initialized') return new Response(null, { status: 202 })
      let result
      if (method === 'initialize') result = { protocolVersion: '2025-11-25', capabilities: { tools: {} } }
      else if (method === 'tools/list') {
        result = { tools: [{ name: card.name, inputSchema: { type: 'object' } }] }
        if (fault === 'extra tool') result.tools.push({ name: 'write' })
        if (fault === 'cursor') result.nextCursor = 'next'
      } else {
        assert.equal(method, 'tools/call')
        assert.deepEqual(params, { name: card.name, arguments: args })
        if (fault === 'denied') return new Response(marker, { status: 403 })
        if (fault === 'redirect') return Response.redirect('https://other.example')
        if (fault === 'oversize') return new Response('x'.repeat(262145))
        result = { content: [{ type: 'text', text: fault === 'mismatch' ? 'other' : expected }] }
        if (fault === 'leak') result.structuredContent = { marker }
        if (fault === 'error') result.isError = true
      }
      return Response.json({ jsonrpc: '2.0', id: fault === 'id' ? 99 : id, result },
        { headers: fault === 'cache' ? {} : { 'cache-control': 'private, no-store' } })
    }
    const form = new URLSearchParams(await req.text())
    if (url.pathname === '/par') {
      assert.equal(form.get('scope'), scope)
      assert.equal(form.get('redirect_uri'), callback)
      state = form.get('state')
      return Response.json({ request_uri: 'urn:ietf:params:oauth:request_uri:fixture', expires_in: 90 }, { status: 201 })
    }
    if (url.pathname === '/revoke') {
      assert.equal(form.get('token'), 'fixture-access')
      if (fault === 'revoke') return new Response(null, { status: 503 })
      f.revoked = true
      return Response.json({})
    }
    assert.equal(url.pathname, '/token')
    f.tokenRequests++
    assert.ok(form.get('code_verifier'))
    return Response.json({ sub: did, token_type: 'DPoP', scope, expires_in: 3600,
      access_token: 'fixture-access', refresh_token: 'fixture-refresh' })
  })
  return f
}

const faults = {
  expired: { expired: true }, subject: { sub: owner }, issuer: { iss: 'https://other.example' },
  audience: { aud: 'https://other.example' }, broad: { scope: 'atproto transition:generic' },
  room: { scope: cases[2].scope.replace('skey=room', 'skey=other') },
}

test('no implicit trial or caller-supplied target', async () => {
  const f = fixture(cases[0])
  await assert.rejects(run(cases[0], f), /disabled/)
  await assert.rejects(run({ ...cases[0], args: { rkey: 'other', cid } }, f, true), /disabled/)
  assert.deepEqual(f.calls, [])
})

for (const card of cases) {
  test(card.name + ' makes one pinned call and revokes without returning content', async () => {
    const f = fixture(card)
    assert.equal(await run(card, f, true), undefined)
    assert.deepEqual(f.calls, ['initialize', 'notifications/initialized', 'tools/list', 'tools/call'])
    assert.equal(f.revoked, true)
  })
}

for (const fault of [...Object.keys(faults), 'changed', 'extra tool', 'cursor', 'id', 'denied',
  'redirect', 'oversize', 'mismatch', 'leak', 'error', 'cache', 'revoke']) {
  test('fail closed on ' + fault, async () => {
    const card = cases[2]
    const f = fixture(card, fault)
    await assert.rejects(run(card, f, true), { message: 'Trial incomplete' })
    assert.equal(f.revoked, fault !== 'revoke')
    if (faults[fault]) assert.deepEqual(f.calls, [])
    else if (fault === 'changed' || fault === 'id') assert.deepEqual(f.calls, ['initialize'])
    else if (['extra tool', 'cursor'].includes(fault)) assert.ok(!f.calls.includes('tools/call'))
    else assert.equal(f.calls.filter(m => m === 'tools/call').length, 1)
  })
}


test('synthetic owner revoke denies one discovery request without refresh or reconnect', async () => {
  const card = cases[0]
  const f = fixture(card)
  const session = await f.consent(card.scope)
  try {
    const discover = id => session.fetchHandler('/mcp', {
      method: 'POST', redirect: 'error', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id, method: 'tools/list', params: {} }),
    })
    assert.equal((await discover(1)).status, 200)
    f.revoked = true
    assert.equal((await session.getTokenInfo(false)).expired, false)
    assert.equal((await discover(2)).status, 403)
    assert.deepEqual(f.calls, ['tools/list', 'tools/list'])
    assert.equal(f.tokenRequests, 1)
  } finally {
    await session.signOut()
  }
})

import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash, randomBytes } from 'node:crypto'
import { mkdtemp, readFile, realpath, rm, stat } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { once } from 'node:events'
import { createServer } from 'node:http'
import { loopback } from './login.mjs'
import { isolatedRead, trial } from './vault-card.mjs'

const base = 'https://pds.example'
const agent = 'did:plc:' + 'a'.repeat(24)
const owner = 'did:plc:' + 'b'.repeat(24)
const scope = 'atproto space:ink.fieldnotes.vault?authority=' + owner + '&skey=one&action=read'
const marker = 'private-canary'
const ref = () => randomBytes(16).toString('hex')
const hash = (s) => createHash('sha256').update(s).digest('hex')
const meta = ['list_vaults', 'get_vault_info', 'list_pages']
const target = { authority: owner, skey: 'one', incomplete: false }

async function fixture(t, tool = 'read_page', fault = '') {
  const probe = createServer()
  probe.listen(0, '127.0.0.1')
  await once(probe, 'listening')
  const port = probe.address().port
  await new Promise((resolve) => probe.close(resolve))
  const callback = 'http://127.0.0.1:' + port + '/callback'
  const dir = await realpath(await mkdtemp(join(tmpdir(), 'vault-test-')))
  t.after(() => rm(dir, { recursive: true, force: true }))
  const page = tool === 'read_page'
  const data = page
    ? { ...target, rkey: 'day-2026-12-20', title: marker, blocks: [] }
    : tool === 'list_vaults'
      ? { vaults: [target], incomplete: false }
      : tool === 'list_pages'
        ? { ...target, pages: [] }
        : { ...target, name: null }
  if (fault === 'wrong vault') data.skey = 'other'
  if (fault === 'incomplete') data.incomplete = true
  if (fault === 'second') data.vaults.push(target)
  const text = JSON.stringify(data)
  const card = {
    enabled: true,
    ownerApproved: true,
    auditApproved: true,
    ordinaryGrantAbsent: true,
    sharedCallerAccepted: true,
    existingGrants: 'checked',
    storedLogsChecked: true,
    agent,
    owner,
    issuer: base,
    port,
    scope,
    tool,
    skey: 'one',
    build: page ? 'page' : 'metadata',
    rkey: page ? data.rkey : undefined,
    expected: hash(fault === 'snapshot' ? 'different' : text),
    trial: ref(),
    agentRef: ref(),
    clientRef: ref(),
    vaultRef: ref(),
    grantRef: ref(),
    auditDirectory: dir,
    clientId: loopback(callback, () => {}, scope).clientMetadata.client_id,
  }
  const file = join(dir, card.trial + '.jsonl')
  const state = { count: 0, reads: 0, revokes: 0 }
  let csrf
  const browser = globalThis.fetch
  // Browser requests stay on the ephemeral local callback. Every SDK request is intercepted.
  t.mock.method(globalThis, 'fetch', async (req) => {
    state.count++
    const u = new URL(req.url)
    assert.equal(req.redirect, 'error')
    if (u.origin === 'https://plc.directory')
      return Response.json({
        id: agent,
        service: [{ id: '#atproto_pds', type: 'AtprotoPersonalDataServer', serviceEndpoint: base }],
      })
    assert.equal(u.origin, base)
    if (u.pathname === '/.well-known/oauth-protected-resource')
      return Response.json({ resource: base, authorization_servers: [base] })
    if (u.pathname === '/.well-known/oauth-authorization-server')
      return Response.json({
        issuer: base,
        authorization_endpoint: base + '/oauth/authorize',
        token_endpoint: base + '/oauth/token',
        pushed_authorization_request_endpoint: base + '/oauth/par',
        revocation_endpoint: base + '/oauth/revoke',
        response_types_supported: ['code'],
        grant_types_supported: ['authorization_code', 'refresh_token'],
        token_endpoint_auth_methods_supported: ['none'],
        code_challenge_methods_supported: ['S256'],
        dpop_signing_alg_values_supported: ['ES256'],
        authorization_response_iss_parameter_supported: true,
        require_pushed_authorization_requests: true,
        client_id_metadata_document_supported: true,
      })
    assert.ok(req.headers.has('dpop'))
    if (state.jkt) {
      const { jwk } = JSON.parse(Buffer.from(req.headers.get('dpop').split('.')[0], 'base64url'))
      const { crv, kty, x, y } = jwk
      assert.equal(createHash('sha256').update(JSON.stringify({ crv, kty, x, y })).digest('base64url'), state.jkt)
    }
    if (u.pathname === '/mcp') {
      assert.equal(req.headers.get('authorization'), 'DPoP ' + marker)
      const { id, method, params } = await req.json()
      if (method === 'notifications/initialized') return new Response(null, { status: 202 })
      let result
      if (method === 'initialize') result = { protocolVersion: '2025-11-25', capabilities: { tools: {} } }
      else if (method === 'tools/list') {
        const names = page ? [...meta, 'read_page'] : [...meta]
        if (fault === 'extra') names.push('write')
        result = { tools: names.map((name) => ({ name })) }
      } else {
        state.reads++
        assert.equal(method, 'tools/call')
        assert.deepEqual(params, { name: tool, arguments: page ? { rkey: data.rkey } : {} })
        if (fault === 'denied') return new Response(marker, { status: 403 })
        if (fault === 'redirect') return Response.redirect('https://other.example')
        result = { content: [{ type: 'text', text }] }
      }
      return Response.json(
        { id, jsonrpc: '2.0', result },
        { headers: { 'cache-control': 'private, no-store' } },
      )
    }
    const form = new URLSearchParams(await req.text())
    if (u.pathname === '/oauth/par') {
      assert.equal(form.get('scope'), scope)
      assert.equal(form.get('redirect_uri'), callback)
      csrf = form.get('state')
      return Response.json(
        { request_uri: 'urn:ietf:params:oauth:request_uri:fixture', expires_in: 90 },
        { status: 201 },
      )
    }
    if (u.pathname === '/oauth/revoke') {
      assert.equal(form.get('token'), marker)
      state.revokes++
      return Response.json({}, { status: fault === 'revoke' ? 503 : 200 })
    }
    assert.equal(u.pathname, '/oauth/token')
    assert.equal(form.get('grant_type'), 'authorization_code')
    return Response.json({
      sub: fault === 'wrong reader' ? owner : agent,
      scope: fault === 'broad' ? scope + ' transition:generic' : scope,
      token_type: 'DPoP',
      expires_in: 3600,
      access_token: marker,
      refresh_token: 'refresh-private',
    })
  })
  const open = (link) => {
    assert.equal(new URL(link).origin, new URL(callback).origin)
    void browser(link, { redirect: 'manual' }).then((res) => {
      assert.equal(res.status, 302)
      return browser(callback + '?' + new URLSearchParams({ iss: base, state: csrf, code: marker }))
    })
  }
  return { card, file, state, open, run: () => trial(card, open) }
}

for (const tool of [...meta, 'read_page'])
  test('one-shot ' + tool, async (t) => {
    const f = await fixture(t, tool)
    assert.equal(await f.run(), true)
    assert.equal(f.state.reads, 1)
    assert.equal(f.state.revokes, 1)
    const log = await readFile(f.file, 'utf8')
    assert.equal((await stat(f.file)).mode & 0o777, 0o600)
    assert.deepEqual(
      log
        .trim()
        .split('\n')
        .map((s) => JSON.parse(s).outcome),
      ['started', 'grant-checked', 'matched', 'revoke-acknowledged'],
    )
    for (const value of [marker, 'refresh-private', agent, owner, scope, 'day-2026', base, 'callback'])
      assert.ok(!log.includes(value))
    await assert.rejects(f.run(), /Trial incomplete/)
    assert.equal(f.state.reads, 1)
  })
for (const fault of [
  'second',
  'broad',
  'wrong vault',
  'snapshot',
  'extra',
  'denied',
  'redirect',
  'incomplete',
  'revoke',
])
  test('stop on ' + fault, async (t) => {
    const f = await fixture(t, fault === 'second' ? 'list_vaults' : 'read_page', fault)
    await assert.rejects(f.run(), { message: 'Trial incomplete. Check grant and cleanup privately.' })
    assert.equal(f.state.revokes, 1)
    assert.equal(f.state.reads, ['broad', 'extra'].includes(fault) ? 0 : 1)
    const log = await readFile(f.file, 'utf8')
    assert.ok(!log.includes(marker))
    assert.ok(log.includes(fault === 'revoke' ? 'revoke-unconfirmed' : 'revoke-acknowledged'))
  })
test('reject wrong token subject before MCP access', async (t) => {
  const f = await fixture(t, 'read_page', 'wrong reader')
  await assert.rejects(f.run(), /Trial incomplete/)
  assert.equal(f.state.reads, 0)
})
test('no access without exact pins and gates', async (t) => {
  const f = await fixture(t)
  const saved = { ...f.card }
  for (const patch of [
    { enabled: false },
    { existingGrants: 'pending' },
    { ownerApproved: false },
    { storedLogsChecked: false },
    { auditApproved: false },
    { scope: scope.replace(owner, 'self') },
    { scope: scope.replace(owner, '*') },
    { scope: scope.replace('one', '*') },
    { scope: scope + '&action=update' },
    { scope: scope + '&collection=ink.fieldnotes.page' },
    { clientId: 'other' },
    { agent: owner },
    { rkey: '../message' },
  ]) {
    Object.assign(f.card, saved, patch)
    await assert.rejects(f.run(), /Trial incomplete/)
  }
  assert.equal(f.state.count, 0)
})

test('isolated caller receives only the verified read after revocation', async (t) => {
  const { card, state, open, file } = await fixture(t)
  const request = { name: card.tool, arguments: { rkey: card.rkey } }
  const desk = { open, enrol: async (jkt) => {
    assert.equal(state.count, 0)
    assert.match(jkt, /^[a-zA-Z0-9_-]{43}$/)
    state.jkt = jkt
    return true
  } }
  for (const bad of [{ ...request, issuer: base }, { ...request, name: 'list_pages' },
    { ...request, arguments: { rkey: 'other' } }, { ...request, name: 'write' }])
    await assert.rejects(isolatedRead(card, bad, desk))
  for (const patch of [{ sharedCallerAccepted: false }, { ordinaryGrantAbsent: false }, { existingGrants: 'risk-accepted' }])
    await assert.rejects(isolatedRead({ ...card, ...patch }, request, desk))
  assert.equal(state.count, 0)
  const data = await isolatedRead(card, request, desk)
  assert.deepEqual(data, { ...target, rkey: card.rkey, title: marker, blocks: [] })
  assert.equal(state.revokes, 1)
  assert.ok(state.jkt)
  assert.ok(!(await readFile(file, 'utf8')).includes(state.jkt))
  await assert.rejects(isolatedRead(card, request, desk))
  assert.equal(state.reads, 1)
})

test('no PAR after desk refusal and no reuse after restart', async (t) => {
  const { card, state, open } = await fixture(t, 'list_pages')
  for (const approve of [false, true])
    await assert.rejects(isolatedRead(card, { name: card.tool, arguments: {} }, { open, enrol: () => approve }))
  assert.equal(state.count, 0)
})

test('reader job has separate operator and caller sockets, disabled by default', async () => {
  const { render } = await import('./vault-job.mjs')
  const job = render('demo', 1011, 1012, 1013, 1014)
  assert.match(job, /Disabled<\/key><true\/>/)
  assert.ok(job.includes('/Library/AgentReaders/demo/sock/tool</string>'))
  assert.ok(job.includes('/Library/AgentReaders/demo/state/desk</string>'))
  assert.deepEqual([...job.matchAll(/SockPathMode<\/key><integer>(\d+)/g)].map(m => Number(m[1])), [0o660, 0o600])
  for (const args of [['../bad', 1, 2, 3, 4], ['demo', 1, 1, 2, 3], ['demo', 1, 0, 2, 3], ['demo', 1, 2, 3, 3]])
    assert.throws(() => render(...args))
})

test('bounded request framing refuses extra lines, malformed bytes, oversized input and EOF', async () => {
  const { line } = await import('./vault-service.mjs')
  const { Readable } = await import('node:stream')
  function read(bytes) {
    const stream = Readable.from([Buffer.from(bytes)])
    stream.setTimeout = () => {}
    return line(stream, 8, 100)
  }
  assert.equal(await read('hello\n'), 'hello')
  for (const bytes of ['a\nb\n', [255, 10], '12345678\n', 'abc'])
    await assert.rejects(read(bytes))
})

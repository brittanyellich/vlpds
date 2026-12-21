// Synthetic rehearsal only. Not an operator tool. Test fixture for ../../offline-login-*.test.mjs.
import { loginOnly, discoveryOnly, loginPlan } from '../../vault-login-only.mjs'
import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash, randomBytes } from 'node:crypto'
import { mkdtemp, readFile, realpath, rm, stat } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { once } from 'node:events'
import { createServer } from 'node:http'
import { loopback } from '../../login.mjs'
import { closeOnce } from '../../vault-close-once.mjs'
import { Client } from '@modelcontextprotocol/sdk/client/index.js'
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js'
import { servePair } from '../../vault-pair.mjs'
import { pageHash } from '../../vault-snapshot.mjs'
import { trial } from '../../vault-card.mjs'

const base = 'https://pds.example'
const agent = 'did:plc:' + 'a'.repeat(24)
const owner = 'did:plc:' + 'b'.repeat(24)
const scope = 'atproto space:ink.fieldnotes.vault?authority=' + owner + '&skey=exampleK9W2&action=read'
const marker = 'private-canary'
const ref = () => randomBytes(16).toString('hex')
const hash = (s) => createHash('sha256').update(s).digest('hex')
const meta = ['list_vaults', 'get_vault_info', 'list_pages']
const target = { authority: owner, skey: 'exampleK9W2', incomplete: false }

export async function fixture(t, tool = 'read_page', fault = '', fixed = false) {
  const probe = createServer()
  probe.listen(fixed || fault.startsWith('pair') ? 18000 + (process.pid % 20000) : 0, '127.0.0.1')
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
    existingGrants: 'checked',
    storedLogsChecked: true,
    agent,
    owner,
    issuer: base,
    port,
    scope,
    tool,
    skey: 'exampleK9W2',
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
  let csrf, shown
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
    if (u.pathname === '/mcp') {
      if (card.loginOnly) {
        const body = await req.clone().json()
        state.events.push(body.method)
        assert.notEqual(body.method, 'tools/call')
      }
      assert.equal(req.headers.get('authorization'), 'DPoP ' + (state.rotated ? 'replacement' : marker))
      if (state.rejectRead) return new Response(null,{status:401})
      if (state.closed) {
        state.oldAccess++
        if (fault === 'challenge') return new Response(null,{status:401,headers:{'www-authenticate':'DPoP error="use_dpop_nonce"'}})
        return new Response(null, {status: fault === 'still valid' ? 200 : 401})
      }
      const { id, method, params } = await req.json()
      if (method === 'notifications/initialized') return new Response(null, { status: 202 })
      let result
      if (method === 'initialize') result = { protocolVersion: '2025-11-25', capabilities: { tools: {} } }
      else if (method === 'tools/list') {
        const names = page ? [...meta, 'read_page'] : [...meta]
        if (fault === 'extra') names.push('write')
        result = { tools: names.map((name) => ({ name })) }
        if (fault === 'content') result.tools[0].content = marker
      } else {
        state.reads++
        if (Array.isArray(card.pages)) {
          assert.equal(params.arguments.rkey, card.pages[state.reads - 1].rkey)
          return Response.json({id,jsonrpc:'2.0',result:{content:[{type:'text',text:JSON.stringify({...data,rkey:params.arguments.rkey})}]}},{headers:{'cache-control':'private, no-store'}})
        }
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
      state.par = true
      state.parCount = (state.parCount ?? 0) + 1
      const { crv, kty, x, y } = JSON.parse(Buffer.from(req.headers.get('dpop').split('.')[0], 'base64url')).jwk
      assert.equal(shown, createHash('sha256').update(JSON.stringify({ crv, kty, x, y })).digest('base64url'))
      assert.equal(form.get('scope'), scope)
      assert.equal(form.get('redirect_uri'), callback)
      csrf = form.get('state')
      return Response.json(
        { request_uri: 'urn:ietf:params:oauth:request_uri:fixture', expires_in: 90 },
        { status: 201 },
      )
    }
    if (u.pathname === '/oauth/revoke') {
      assert.equal(form.get('token'), state.rotated ? 'replacement' : marker)
      if (card.loginOnly) state.events.push('revoke')
      state.revokes++
      state.closed = true
      return Response.json({}, { status: fault === 'revoke' ? 503 : 200 })
    }
    assert.equal(u.pathname, '/oauth/token')
    if (form.get('grant_type') === 'refresh_token') {
      if (fault === 'pair-renew') {
        assert.equal(form.get('refresh_token'), 'refresh-private')
        assert.equal(state.rotated, undefined)
        if (state.beforeRotation) await state.beforeRotation()
        if (state.refuseRotation) return Response.json({error:'invalid_grant'},{status:400})
        state.rotated = true
        return Response.json({sub:agent,scope,token_type:'DPoP',expires_in:900,access_token:'replacement',refresh_token:'rotated'})
      }
      if (card.loginOnly) state.events.push('refresh')
      state.refreshes++
      assert.equal(state.closed, true)
      assert.equal(form.get('refresh_token'), 'refresh-private')
      return Response.json({error: fault === 'bad error' ? 'invalid_request' : 'invalid_grant'}, {status:400})
    }
    assert.equal(form.get('grant_type'), 'authorization_code')
    return Response.json({
      sub: fault === 'wrong reader' ? owner : agent,
      scope: fault === 'broad' ? scope + ' transition:generic' : scope,
      token_type: 'DPoP',
      expires_in: fault === 'overlong' ? 901 : 900,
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
  const confirm = async jkt => {
    assert.equal(state.par, undefined)
    assert.match(jkt, /^[A-Za-z0-9_-]{43}$/)
    shown = jkt
    return fault !== 'cancel'
  }
  return { card, registry:[{agent,port}], file, state, open, confirm, run: () => trial(card, open, confirm) }
}


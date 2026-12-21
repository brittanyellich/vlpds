import { PassThrough } from 'node:stream'
import { attendedLogin } from './vault-login-attended.mjs'
import { loginOnly, discoveryOnly, loginPlan } from './vault-login-only.mjs'
import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash, randomBytes, randomInt } from 'node:crypto'
import { mkdtemp, readFile, realpath, rm, stat } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { EventEmitter, once } from 'node:events'
import { createServer } from 'node:http'
import { loopback } from './login.mjs'
import { closeOnce } from './vault-close-once.mjs'
import { Client } from '@modelcontextprotocol/sdk/client/index.js'
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js'
import { exchange } from './vault-attended.mjs'
import { servePair, checkPorts } from './vault-pair.mjs'
import { pageHash } from './vault-snapshot.mjs'
import { trial } from './vault-card.mjs'

const base = 'https://pds.example'
const agent = 'did:plc:' + 'a'.repeat(24)
const owner = 'did:plc:' + 'b'.repeat(24)
const scope = 'atproto space:ink.fieldnotes.vault?authority=' + owner + '&skey=one&action=read'
const marker = 'private-canary'
const ref = () => randomBytes(16).toString('hex')
const hash = (s) => createHash('sha256').update(s).digest('hex')
const meta = ['list_vaults', 'get_vault_info', 'list_pages']
const target = { authority: owner, skey: 'one', incomplete: false }

async function fixture(t, tool = 'read_page', fault = '', fixed = false, skey = target.skey) {
  const scope = 'atproto space:ink.fieldnotes.vault?authority=' + owner + '&skey=' + skey + '&action=read'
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
    skey,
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
      state.mcpStarted = true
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
  return { card, file, state, open, confirm, run: () => trial(card, open, confirm) }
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
  'overlong',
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
    assert.equal(f.state.reads, ['broad', 'overlong', 'extra'].includes(fault) ? 0 : 1)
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

test('owner cancellation before PAR sends no authorization request', async t => {
  const f = await fixture(t, 'list_vaults', 'cancel')
  await assert.rejects(f.run(), /Trial incomplete/)
  assert.equal(f.state.par, undefined)
  assert.equal(f.state.reads, 0)
})

for (const mode of ['oauth','withdraw']) for (const fault of ['', 'still valid','bad error']) {
  test('single closure ' + mode + ' ' + fault, async t => {
    const {card, file, state, open, confirm} = await fixture(t,'list_vaults', fault)
    Object.assign(state,{refreshes:0, oldAccess:0})
    const lines = []
    const exit = await closeOnce(card,open,confirm,mode,async () => {
      assert.equal(state.revokes,0)
      state.closed = true
      return true
    }, line => lines.push(line))
    assert.equal(state.parCount,1)
    assert.equal(state.reads,1)
    assert.equal(state.revokes,1)
    assert.equal(state.oldAccess,1)
    assert.equal(state.refreshes,fault === 'still valid' ? 0 : 1)
    assert.equal(exit,fault ? 2 : 1)
    assert.deepEqual(lines,[fault ? 'Closure incomplete. Stop.' : 'Access 401. Refresh 400 invalid_grant. Stopped.'])
    assert.doesNotMatch(await readFile(file,'utf8'),/refresh-private|private-canary|dpopJwk/)
  })
}

test('busy callback aborts before any discovery or PAR', async t => {
  const f = await fixture(t)
  const server = createServer()
  server.listen(f.card.port,'127.0.0.1')
  await once(server,'listening')
  t.after(() => server.close())
  await assert.rejects(f.run(),/Trial incomplete/)
  assert.equal(f.state.count,0)
})

test('six pinned pages, one consent, one revoke, no extra output',async t=>{
  const f=await fixture(t)
  const pins=Array.from({length:6},(_,i)=>({rkey:'p'+i,expected:pageHash({...target,rkey:'p'+i,title:marker,blocks:[]})}))
  delete f.card.expected
  delete f.card.rkey
  f.card.pages=pins
  const results=[]
  await trial(f.card,f.open,f.confirm,(...row)=>results.push(row))
  assert.deepEqual(results,pins.map(p=>[p.rkey,true]))
  assert.equal(f.state.parCount,1)
  assert.equal(f.state.revokes,1)
  assert.equal(f.state.reads,6)
})

test('pair host connects via SDK, reads twice and signs out on MCP close', {timeout:8000}, async t => {
  const f = await fixture(t, 'read_page', 'pair')
  const [left, right] = InMemoryTransport.createLinkedPair()
  const client = new Client({name:'local',version:'1'})
  const stop = new AbortController()
  t.after(() => stop.abort())
  const host = servePair({...f.card,mode:'pair-v2',pages:'whole',expires:Math.floor(Date.now()/1000)+600},
    left, f.open, text => f.confirm(text.split('JKT: ')[1].split('\n')[0].replaceAll(' ','')), stop.signal, [f.card])
  await Promise.race([client.connect(right),host])
  for(let i=0;i<2;i++) {
    const result = await client.callTool({name:'read_page',arguments:{rkey:f.card.rkey}})
    assert.equal(JSON.parse(result.content[0].text).title,marker)
  }
  await client.close()
  await host
  assert.equal(f.state.reads,2)
  assert.equal(f.state.revokes,1)
  assert.doesNotMatch(await readFile(f.file,'utf8'),/private-canary|refresh-private|day-2026/)
})

test('snapshot mismatches still report each pinned page',async t=>{
  const f=await fixture(t)
  delete f.card.expected
  delete f.card.rkey
  f.card.pages=['first','second'].map(rkey=>({rkey,expected:hash('mismatch')}))
  const results=[]
  await assert.rejects(trial(f.card,f.open,f.confirm,(...row)=>results.push(row)))
  assert.deepEqual(results,[['first',false],['second',false]])
  assert.equal(f.state.revokes,1)
})

test('rotated session stops on denial and signs out the latest token', {timeout:8000}, async t => {
  const f = await fixture(t, 'read_page', 'pair-renew')
  const [left,right] = InMemoryTransport.createLinkedPair()
  const client = new Client({name:'local',version:'1'})
  const stop = new AbortController()
  t.after(() => stop.abort())
  const host = servePair({...f.card,mode:'pair-v2',pages:'whole',expires:Math.floor(Date.now()/1000)+3600},
    left, f.open, text => f.confirm(text.split('JKT: ')[1].split('\n')[0].replaceAll(' ','')), stop.signal, [f.card])
  await Promise.race([client.connect(right),host])
  const now = Date.now()
  t.mock.method(Date,'now',()=>now + 860000)
  const read = () => client.callTool({name:'read_page',arguments:{rkey:f.card.rkey}})
  assert.equal(JSON.parse((await read()).content[0].text).title,marker)
  assert.equal(f.state.rotated,true)
  f.state.rejectRead = true
  const denied = await read().catch(()=>null)
  assert.ok(denied === null || denied.isError)
  await host
  assert.equal(f.state.revokes,1)
  assert.equal(f.state.reads,1)
})

for (const fault of ['denial', 'shutdown']) test('refresh stops on ' + fault, {timeout:8000}, async t => {
  const f = await fixture(t, 'read_page', 'pair-renew')
  const [left,right] = InMemoryTransport.createLinkedPair()
  const client = new Client({name:'local',version:'1'})
  const stop = new AbortController()
  t.after(() => stop.abort())
  const host = servePair({...f.card,mode:'pair-v2',pages:'whole',expires:Math.floor(Date.now()/1000)+3600},
    left, f.open, text => f.confirm(text.split('JKT: ')[1].split('\n')[0].replaceAll(' ','')), stop.signal, [f.card])
  await Promise.race([client.connect(right),host])
  const now = Date.now()
  t.mock.method(Date,'now',()=>now + 860000)
  let attempts = 0
  f.state.beforeRotation = () => {
    attempts++
    if (fault === 'shutdown') stop.abort()
  }
  f.state.refuseRotation = fault === 'denial'
  const response = await client.callTool({name:'read_page',arguments:{rkey:f.card.rkey}}).catch(()=>null)
  assert.ok(!response || response.isError)
  // On invalid_grant the SDK may already have purged the local session.
  const outcome = await host.then(()=>true,()=>false)
  assert.equal(attempts,1)
  assert.equal(f.state.reads,0)
  assert.equal(outcome, f.state.revokes === 1)
  if (fault === 'shutdown') assert.equal(f.state.revokes,1)
})

test('native denial keeps PAR, browser and local and remote MCP closed', async t => {
  const f = await fixture(t, 'read_page', 'pair')
  const stop = new AbortController()
  const card = { ...f.card, mode: 'pair-v2', pages: [f.card.rkey], expires: Math.floor(Date.now() / 1000) + 600,
    access_token: 'token-canary', privateKey: 'private-key-canary', refresh_token: 'refresh-canary' }
  const sideEffects = []
  const local = { start() { sideEffects.push('local MCP') } }
  let sent
  const confirm = async display => {
    const helper = new EventEmitter()
    helper.stdin = new PassThrough()
    helper.stdout = new PassThrough()
    helper.kill = () => {}
    const pending = exchange(helper, display, stop.signal)
    sent = JSON.parse(helper.stdin.read().subarray(4))
    helper.stdout.end('APPROVED')
    return pending
  }
  await assert.rejects(servePair(card, local, () => sideEffects.push('browser'), confirm, stop.signal, [card]))
  assert.deepEqual(Object.keys(sent), ['nonce', 'display'])
  assert.doesNotMatch(JSON.stringify(sent), /canary|refresh|privateKey|access_token|auditDirectory|dpop|Bearer/i)
  for (const field of [card.owner, card.agent, card.clientId, card.rkey, String(card.expires), 'General', 'Other agents'])
    assert.ok(sent.display.includes(field))
  assert.match(sent.display, /JKT: (?:[A-Za-z0-9_-]{4} ){10}[A-Za-z0-9_-]{3}\n/)
  assert.equal(f.state.par, undefined)
  assert.equal(f.state.reads, 0)
  assert.equal(f.state.mcpStarted, undefined)
  assert.deepEqual(sideEffects, [])
})

for (const fault of ['','wrong reader','broad','extra','revoke','still valid','bad error','challenge','unconfirmed','content','cancel']) {
  test('login only: ' + (fault || 'metadata handshake and immediate closure'), async t => {
    const f = await fixture(t, 'read_page', fault, true)
    const {card,state} = f
    delete card.rkey
    delete card.expected
    delete card.tool
    Object.assign(card,{mode:'pair-v2',loginOnly:true,pages:['unused-login-check'],expires:Math.floor(Date.now()/1000)+300})
    Object.assign(state,{events:[],oldAccess:0,refreshes:0})
    const run = () => loginOnly(loginPlan(card),f.open,f.confirm,async () => {
      assert.equal(state.revokes,0)
      if (fault === 'unconfirmed') return false
      state.events.push('withdraw')
      state.closed = true
      return true
    })
    if (fault) await assert.rejects(run(),/Login-only verification incomplete/)
    else {
      assert.equal(await run(),true)
      assert.deepEqual(state.events,['initialize','notifications/initialized','tools/list','withdraw','tools/list','refresh','revoke'])
      assert.equal(state.parCount,1)
      assert.equal(state.revokes,1)
      assert.equal(state.oldAccess,1)
      assert.equal(state.refreshes,1)
      await assert.rejects(run())
      assert.equal(state.parCount,1)
      for (const edit of [{loginOnly:false},{pages:'whole'},{pages:['a','b']},{tool:'read_page'},
        {expires:Math.floor(Date.now()/1000)+301}]) assert.throws(()=>loginPlan({...card,...edit}))
    }
    assert.equal(state.reads,0)
    assert.ok(!state.events.includes('tools/call'))
    if (!fault) assert.match(await readFile(f.file,'utf8'),/discovery-only-zero-tool-calls/)
    if (fault === 'cancel') assert.equal(state.par,undefined)
    else assert.equal(state.revokes,1)
    if (['wrong reader','broad'].includes(fault)) assert.deepEqual(state.events,['revoke'])
    if (['still valid','challenge','unconfirmed','content'].includes(fault)) assert.equal(state.refreshes,0)
    const log = await readFile(f.file,'utf8')
    for (const secret of [marker,agent,owner,scope,'refresh-private']) assert.ok(!log.includes(secret))
  })
}
test('login-only transport refuses tool requests before any network send',async () => {
  let sends = 0
  for (const phase of ['login','cleanup','access','refresh']) {
    const send = discoveryOnly(base, () => phase, async () => { sends++ })
    for (const method of ['tools/call','resources/read','prompts/get']) {
      const body = JSON.stringify({jsonrpc:'2.0',id:2,method,params:{name:'read_page',arguments:{rkey:'one'}}})
      await assert.rejects(send(base+'/mcp',{method:'POST',body}))
    }
  }
  assert.equal(sends,0)
})

test('attended login validates plan and port registry before callbacks and shares one deadline', async t => {
  const f = await fixture(t, 'read_page', '', true)
  const { card, state } = f
  delete card.rkey
  delete card.expected
  delete card.tool
  Object.assign(card, {
    mode: 'pair-v2', loginOnly: true, pages: ['unused-login-check'],
    expires: Math.floor(Date.now() / 1000) + 300,
  })
  Object.assign(state, { events: [], oldAccess: 0, refreshes: 0 })
  const registry = [{ agent: card.agent, port: card.port }]
  const unexpected = t.mock.fn(() => { throw Error('Unexpected callback') })
  const blocked = { openBrowser: unexpected, approve: unexpected, withdraw: unexpected }
  await assert.rejects(attendedLogin({ ...card, loginOnly: false }, registry, blocked))
  await assert.rejects(attendedLogin(card, [{ agent: card.agent, port: card.port + 1 }], blocked))
  assert.equal(unexpected.mock.callCount(), 0)
  assert.equal(state.count, 0)
  await assert.rejects(readFile(f.file), { code: 'ENOENT' })

  let deadline
  const ok = await attendedLogin(card, registry, {
    openBrowser: f.open,
    approve(display, signal, jkt) {
      assert.ok(signal instanceof AbortSignal)
      assert.equal(signal.aborted, false)
      assert.ok(display.includes(jkt.match(/.{1,4}/g).join(' ')))
      assert.ok(display.includes(new Date(card.expires * 1000).toISOString()))
      deadline = signal
      return f.confirm(jkt)
    },
    withdraw(signal) {
      assert.equal(signal, deadline)
      assert.equal(signal.aborted, false)
      state.events.push('withdraw')
      state.closed = true
      return true
    },
  })
  assert.equal(ok, true)
  assert.deepEqual(state.events, [
    'initialize', 'notifications/initialized', 'tools/list', 'withdraw', 'tools/list', 'refresh', 'revoke',
  ])
  assert.equal(state.reads, 0)
})

// Synthetic-only rehearsal. No operator entry point or real inventory.
const used = new WeakSet()
function check(ok) { if (!ok) throw Error('Stopped') }

function budget(word,expires,now=Date.now()){
  if(word==='CHECKED') return 90000
  if(['RISKS','LOGIN-ONLY'].includes(word)) return 30000
  check(['APPROVED','WITHDRAWN'].includes(word) && Number.isSafeInteger(expires))
  const left=expires*1000-now
  check(left>0 && left<=300000)
  return left
}

// Synthetic tests inject a stream. No operator input is accepted here.
async function readWord(tty,word,prompt,{expires,tail}={}) {
  check(tty.isTTY && !tty.isRaw && !tty.destroyed && !tty.readableEnded)
  check(word==='CHECKED' ? /^[A-Za-z0-9_-]{4}$/.test(tail ?? '') : tail===undefined)
  budget(word,expires)
  const drain=()=>{ tty.pause(); while(tty.read()!==null) {} }
  drain()
  tty.setRawMode(true)
  try {
    drain()
    return await new Promise((resolve,reject)=>{
      let wanted,timer,settle,deadline,early=false,pos=0
      const stop=()=>finish(false)
      function finish(ok){
        clearTimeout(timer)
        clearTimeout(settle)
        tty.pause()
        tty.off('data',onData)
        for(const event of ['error','end','close']) tty.off(event,stop)
        if(ok) resolve(true)
        else reject(Error('Stopped'))
      }
      function onData(chunk){
        if(!wanted){ early=true;return }
        if(Date.now()>=deadline || !Buffer.isBuffer(chunk) || chunk.length!==1 ||
           chunk[0]!==wanted[pos++])return stop()
        if(pos===wanted.length)finish(true)
      }
      for(const event of ['error','end','close'])tty.once(event,stop)
      tty.on('data',onData)
      settle=setTimeout(()=>{
        if(early)return stop()
        try {
          const alphabet='23456789ABCDEFGHJKMNPQRSTUVWXYZ'
          const challenge=word+'-'+Array.from({length:3},()=>alphabet[randomInt(alphabet.length)]).join('')
          const now=Date.now()
          const remaining=budget(word,expires,now)
          deadline=now+remaining
          timer=setTimeout(stop,remaining)
          wanted=Buffer.from(challenge+(tail?'-'+tail:'')+'\r')
          prompt('Type '+challenge+(tail?' followed by a hyphen and the last 4 vault-key characters from the Spaces address bar':'')+' slowly, then Return. No paste.')
        } catch { stop() }
      },250)
      tty.resume()
    })
  } finally {
    try { drain() } finally { tty.setRawMode(false) }
    drain()
  }
}

// The fixture supplies a public test inventory and separate synthetic release digest.
// Only allow the example issuer. No exception to production consent checks is exported.
async function rehearse(f, { bytes, digest, registry, show, ask }) {
  let client
  let withdrawn = false
  try {
    check(!used.has(f))
    used.add(f)
    check(Buffer.isBuffer(bytes) && bytes.length <= 16384 &&
      createHash('sha256').update(bytes).digest('hex') === digest)
    const entries = JSON.parse(bytes)
    check(Array.isArray(entries) && entries.length === 1)
    const [pair] = entries
    const card = structuredClone(f.card)
    check(pair.issuer === 'https://pds.example' &&
      ['owner','agent','issuer','skey'].every(k => pair[k] === card[k]) &&
      [pair.owner,pair.agent].every(d => /^did:plc:[a-z2-7]{24}$/.test(d)) &&
      pair.owner !== pair.agent && /^[A-Za-z0-9_-]{5,128}$/.test(pair.skey))
    const ports = structuredClone(registry)
    checkPorts(card, ports)
    const scope = 'atproto space:ink.fieldnotes.vault?authority=' + pair.owner +
      '&skey=' + pair.skey + '&action=read'
    const callback = 'http://127.0.0.1:' + card.port + '/callback'
    check(card.scope === scope && card.clientId === loopback(callback, () => {}, scope).clientMetadata.client_id)
    const decide = async (word, message, options) => check(await ask(word, message, options) === true)
    show([pair.issuer,pair.owner,pair.agent].join('\n'))
    await decide('CHECKED','Check the Spaces address, members and protected inbox.',{tail:pair.skey.slice(-4)})
    show([pair.skey,card.clientId].join('\n'))
    await decide('RISKS','Whole-vault read including chat, shared account exposure. Config-only logging, no redaction proof. Receipts, last use and email only. Skip baselines and accept existing grant risk.')
    await decide('LOGIN-ONLY','Discovery only, zero tool calls, 300 seconds maximum. No retry.')
    const expires = Math.floor(Date.now()/1000) + 300
    // Only this synthetic fixture models risk acceptance. Never supply a live card.
    Object.assign(card,{expires,mode:'pair-v2',loginOnly:true,pages:['unused-login-check']})
    Object.assign(f.state,{events:[],oldAccess:0,refreshes:0})
    f.card.loginOnly = true
    return await attendedLogin(card,ports,{
      openBrowser:f.open,
      async approve(display,signal,jkt) {
        client = card.clientId
        show(display)
        await decide('APPROVED','Compare all fields and the full fingerprint. Enter password and second factor only on the owner site.',{expires})
        check(!signal.aborted && Date.now() < expires*1000)
        return f.confirm(jkt)
      },
      async withdraw(signal) {
        await decide('WITHDRAWN','Check last use. Withdraw this exact approval before confirming.',{expires})
        check(!signal.aborted && Date.now() < expires*1000)
        withdrawn = true
        f.state.events.push('withdraw')
        f.state.closed = true
        return true
      },
    })
  } catch {
    show('Did not match or timed out. Stopped. Do not retry.')
    return false
  } finally {
    if (client) {
      show('Check Connected apps in both accounts. Remove only this trial client and confirm none remains:\n'+client)
      show('Retain receipts and check alert mail. Clear trial profiles and wait 10 minutes after cleanup. No retry.')
      if (!withdrawn) show('Withdraw this approval now at /account/vault-approval if still active.')
    }
  }
}

const unusedVault = 'exampleK9W2'
const stopLine = 'Did not match or timed out. Stopped. Do not retry.'
const withdrawLine = 'Withdraw this approval now at /account/vault-approval if still active.'
const stream = () => Object.assign(new PassThrough(), {isTTY:true,setRawMode(v){this.isRaw=v}})
const typeSlowly = (tty, line) => { for (const c of line) tty.write(c) }

async function rehearsal(t, fault = '') {
  const f = await fixture(t,'read_page',fault,true,unusedVault)
  for (const key of ['tool','rkey','expected']) delete f.card[key]
  const shown = []
  const bytes = Buffer.from(JSON.stringify([{issuer:base,owner,agent,skey:unusedVault}]))
  const options = {
    bytes, digest:hash(bytes), registry:[{agent,port:f.card.port}],
    show:line=>shown.push(line), ask:async()=>true,
  }
  return {f,shown,options,run:()=>rehearse(f,options)}
}

test('rehearsal: hidden address check, fingerprint, discovery only and closure', async t=>{
  const {f,shown,options,run} = await rehearsal(t)
  const words = []
  let deadline
  options.ask = (word,message,opts) => {
    words.push(word)
    if (word === 'CHECKED') assert.doesNotMatch(shown.join(''),/K9W2|localhost/)
    if (word === 'APPROVED') {
      deadline = opts.expires
      assert.ok(shown.at(-1).includes(new Date(deadline*1000).toISOString()))
      assert.match(shown.at(-1),/JKT: (?:[\w-]{4} ){10}[\w-]{3}\n/)
    }
    if (word === 'WITHDRAWN') assert.equal(opts.expires,deadline)
    const tty = stream()
    return readWord(tty,word,line=>{
      const challenge=line.split(' ')[1]
      assert.match(challenge,new RegExp('^'+word+'-[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{3}$'))
      assert.doesNotMatch(line,/K9W2/)
      typeSlowly(tty,challenge+(word==='CHECKED'?'-K9W2':'')+'\r')
    },opts)
  }
  assert.equal(await run(),true)
  assert.deepEqual(words,['CHECKED','RISKS','LOGIN-ONLY','APPROVED','WITHDRAWN'])
  assert.deepEqual(f.state.events,['initialize','notifications/initialized','tools/list','withdraw','tools/list','refresh','revoke'])
  assert.equal(f.state.reads,0)
  assert.equal(await run(),false)
  assert.equal(f.state.parCount,1)
})

for (const fault of ['fingerprint','withdrawal','wrong reader','broad','content','revoke']) {
  test('rehearsal: unconfirmed withdrawal stays last on '+fault,async t=>{
    const {f,shown,options,run} = await rehearsal(t,fault)
    options.ask = async word=>{
      if ((fault==='fingerprint' && word==='APPROVED') ||
          (['withdrawal','revoke'].includes(fault) && word==='WITHDRAWN')) throw Error(marker)
      return true
    }
    assert.equal(await run(),false)
    assert.equal(shown.filter(line=>line===stopLine).length,1)
    assert.equal(shown.at(-4),stopLine)
    assert.ok(shown.at(-3).includes(f.card.clientId))
    assert.equal(shown.at(-1),withdrawLine)
    assert.ok(!shown.join('').includes(marker))
    assert.equal(f.state.reads,0)
    if (fault==='fingerprint') assert.equal(f.state.par,undefined)
    else assert.equal(f.state.revokes,1)
  })
}

test('rehearsal: failed closure after withdrawal does not ask for a second withdrawal',async t=>{
  const {shown,run} = await rehearsal(t,'bad error')
  assert.equal(await run(),false)
  assert.equal(shown.at(-3),stopLine)
  assert.ok(!shown.includes(withdrawLine))
})

for (const error of ['inventory','port','suffix','approval','cancellation']) {
  test('rehearsal: no authorization on invalid '+error,async t=>{
    const {f,shown,options,run} = await rehearsal(t)
    if (error==='inventory') options.bytes=Buffer.from('[]')
    if (error==='port') options.registry[0].port++
    if (error==='approval') f.card.ownerApproved=false
    if (error==='cancellation') options.ask=async word=>word!=='LOGIN-ONLY'
    if (error==='suffix') options.ask=(word,msg,opts)=>{
      const tty=stream()
      return readWord(tty,word,line=>typeSlowly(tty,line.split(' ')[1]+'-K9W3\r'),opts)
    }
    assert.equal(await run(),false)
    assert.equal(f.state.count,0)
    assert.equal(shown.at(-1),stopLine)
    if (['inventory','port','suffix'].includes(error)) assert.doesNotMatch(shown.join(''),/K9W2|localhost/)
    await assert.rejects(readFile(f.file),{code:'ENOENT'})
  })
}

test('rehearsal: early and pasted input fail closed and restore the synthetic stream',async()=>{
  for (const early of [false,true]) {
    const tty=stream()
    const pending=readWord(tty,'RISKS',line=>tty.write(line.split(' ')[1]+'\r'))
    if (early) setImmediate(()=>typeSlowly(tty,'RISKS\r'))
    await assert.rejects(pending,/Stopped/)
    assert.equal(tty.isRaw,false)
  }
})

test('rehearsal: owner checkpoints share an absolute deadline',()=>{
  assert.equal(budget('CHECKED'),90000)
  assert.equal(budget('RISKS'),30000)
  assert.equal(budget('LOGIN-ONLY'),30000)
  assert.equal(budget('APPROVED',400,110000),290000)
  assert.equal(budget('WITHDRAWN',400,399999),1)
  assert.throws(()=>budget('WITHDRAWN',400,400000))
})

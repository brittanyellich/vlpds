// Trusted local host only. One-shot verification never refreshes or releases content.
import { pageHash } from './vault-snapshot.mjs'
import { createHash } from 'node:crypto'
import { lstat, open, realpath } from 'node:fs/promises'
import { join } from 'node:path'
import { isDeepStrictEqual as equal } from 'node:util'
import { boundedFetch, loopback, withGrant } from './login.mjs'

const metadata = ['list_vaults', 'get_vault_info', 'list_pages']
const did = /^did:plc:[a-z2-7]{24}$/
const ref = /^[0-9a-f]{32}$/
const key = /^[a-zA-Z0-9_-]{1,128}$/
const digest = (text) => createHash('sha256').update(text).digest('hex')
function requireThat(ok) {
  if (!ok) throw Error('Card refused')
}

function binding(input) {
  const c = structuredClone(input)
  requireThat(
    c.enabled === true &&
      c.ownerApproved === true &&
      c.storedLogsChecked === true &&
      ['checked', 'risk-accepted'].includes(c.existingGrants) &&
      c.auditApproved === true,
  )
  for (const value of [c.trial, c.agentRef, c.vaultRef, c.clientRef, c.grantRef])
    requireThat(typeof value === 'string' && ref.test(value))
  const url = new URL(c.issuer)
  requireThat(
    url.protocol === 'https:' &&
      c.issuer === url.origin &&
      Number.isInteger(c.port) &&
      c.port >= 1024 &&
      c.port <= 65535,
  )
  requireThat([c.agent, c.owner].every((v) => typeof v === 'string' && did.test(v)) && c.owner !== c.agent)
  requireThat(typeof c.skey === 'string' && key.test(c.skey))
  requireThat(['metadata', 'page'].includes(c.build))
  const names = c.build === 'page' ? [...metadata, 'read_page'] : metadata
  const scope = 'atproto space:ink.fieldnotes.vault?authority=' + c.owner + '&skey=' + c.skey + '&action=read'
  requireThat(c.scope === scope)
  const callback = 'http://127.0.0.1:' + c.port + '/callback'
  requireThat(
    c.clientId ===
      loopback(
        callback,
        () => {
          throw Error()
        },
        scope,
      ).clientMetadata.client_id,
  )
  return { ...c, names, scope }
}

export function plan(input) {
  const c = binding(input)
  const { names } = c
  requireThat(
    typeof c.skey === 'string' &&
      key.test(c.skey) &&
      (c.pages === undefined ? typeof c.expected === 'string' && /^[0-9a-f]{64}$/.test(c.expected)
      : c.tool === 'read_page' && c.expected === undefined && c.rkey === undefined &&
        Array.isArray(c.pages) && c.pages.length > 0 && c.pages.length <= 6 &&
        c.pages.every(p => p && Object.keys(p).length === 2 && typeof p.rkey === 'string' &&
          key.test(p.rkey) && typeof p.expected === 'string' && /^[0-9a-f]{64}$/.test(p.expected)) &&
        new Set(c.pages.map(p => p.rkey)).size === c.pages.length),
  )
  requireThat(names.includes(c.tool))
  if (c.tool === 'read_page' && !c.pages) requireThat(typeof c.rkey === 'string' && key.test(c.rkey))
  else requireThat(c.rkey === undefined)
  return c
}

export function pairPlan(input) {
  const c = binding(input)
  requireThat(c.port < 49152 && c.build === 'page' && c.mode === 'pair-v2')
  requireThat(c.pages === 'whole' || (Array.isArray(c.pages) && c.pages.length >= 1 &&
    c.pages.length <= 6 && new Set(c.pages).size === c.pages.length &&
    c.pages.every(k => typeof k === 'string' && key.test(k))))
  requireThat(Number.isSafeInteger(c.expires) && c.expires * 1000 > Date.now() &&
    c.expires * 1000 <= Date.now() + 14 * 86400000)
  return c
}

export async function receipt(c) {
  const dir = c.auditDirectory
  const stat = await lstat(dir)
  requireThat(
    stat.isDirectory() &&
      stat.uid === process.getuid() &&
      (stat.mode & 0o777) === 0o700 &&
      (await realpath(dir)) === dir,
  )
  // Exclusive creation also spends the local card before consent.
  const file = await open(join(dir, c.trial + '.jsonl'), 'wx', 0o600)
  return {
    async record(outcome, operation = c.tool) {
      const row = {
        trial: c.trial,
        agent: c.agentRef,
        vault: c.vaultRef,
        client: c.clientRef,
        grant: c.grantRef,
        operation,
        time: new Date().toISOString(),
        outcome,
      }
      await file.appendFile(JSON.stringify(row) + '\n')
      await file.sync()
    },
    close: () => file.close(),
  }
}

// Observe the actual issuer response. SDK signOut alone suppresses revoke errors.
export function transport(c, approvedKey, lifetime) {
  // Only a live pair host can opt into rotation. One-shot cards never do.
  let refreshHash, refreshAfter, stopped = false
  const live = () => lifetime && !lifetime.aborted && !stopped && Date.now() < c.expires * 1000
  let accessHash,
    acknowledged = false,
    issued = false,
    exact = false
  const limited = boundedFetch(c.issuer, c.agent, async (request) => {
    const url = new URL(request.url)
    const path = url.pathname
    const local = url.origin === c.issuer
    let form
    if (request.method === 'POST') {
      requireThat(
        local && !url.search && ['/oauth/par', '/oauth/token', '/oauth/revoke', '/mcp'].includes(path),
      )
      if (path !== '/mcp') {
        form = new URLSearchParams(await request.clone().text())
        requireThat(form.get('client_id') === c.clientId)
      }
      {
        const header = JSON.parse(Buffer.from(request.headers.get('dpop').split('.')[0], 'base64url'))
        const { crv, kty, x, y } = header.jwk
        const jkt = createHash('sha256').update(JSON.stringify({ crv, kty, x, y })).digest('base64url')
        requireThat(jkt === approvedKey() && crv === 'P-256' && kty === 'EC')
        if (path === '/oauth/par') requireThat(form.get('scope') === c.scope)
      }
      if (path === '/oauth/token') {
        if (!issued) requireThat(form.get('grant_type') === 'authorization_code')
        else {
          requireThat(live() && exact && Date.now() >= refreshAfter &&
            form.get('grant_type') === 'refresh_token' && form.getAll('refresh_token').length === 1 &&
            digest(form.get('refresh_token')) === refreshHash && !form.has('scope'))
          // An ambiguous exchange must not retry the spent refresh token.
          exact = false
        }
      }
      if (path === '/mcp') {
        const auth = request.headers.get('authorization')
        requireThat(
          exact && (!lifetime || live()) &&
            auth?.startsWith('DPoP ') &&
            digest(auth.slice(5)) === accessHash &&
            request.headers.has('dpop'),
        )
      }
    } else
      requireThat(
        request.method === 'GET' &&
          !request.headers.has('authorization') &&
          (!local ||
            ['/.well-known/oauth-protected-resource', '/.well-known/oauth-authorization-server'].includes(
              path,
            )),
      )
    return fetch(request, { redirect: 'error', signal: AbortSignal.timeout(15000) })
  })
  return {
    async send(input, init) {
      const req = new Request(input, init)
      const token =
        req.url === c.issuer + '/oauth/revoke'
          ? new URLSearchParams(await req.clone().text()).get('token')
          : null
      const res = await limited(req)
      if (lifetime && req.url === c.issuer + '/mcp' && [401, 403].includes(res.status)) {
        const challenge = res.status === 401 && res.headers.has('dpop-nonce') &&
          res.headers.get('www-authenticate')?.includes('error="use_dpop_nonce"')
        if (!challenge) stopped = true
      }
      if (lifetime && issued && req.url === c.issuer + '/oauth/token' && res.status === 400 &&
          res.headers.has('dpop-nonce') && (await res.clone().json()).error === 'use_dpop_nonce') {
        exact = true // The issuer declined the proof before consuming the token.
      }
      if (req.url === c.issuer + '/oauth/token' && res.status === 200) {
        issued = true
        const body = await res.clone().json()
        accessHash = typeof body.access_token === 'string' && body.access_token ? digest(body.access_token) : null
        const next = typeof body.refresh_token === 'string' && body.refresh_token ? digest(body.refresh_token) : null
        // Keep the cleanup path available even on a mismatched response.
        exact =
          !!accessHash && (!lifetime || (live() && !!next && next !== refreshHash)) &&
          body.scope === c.scope &&
          body.sub === c.agent &&
          body.token_type === 'DPoP' &&
          Number.isSafeInteger(body.expires_in) &&
          body.expires_in > 0 &&
          body.expires_in <= 900
        refreshHash = next
        refreshAfter = Date.now() + Math.max(1, body.expires_in - 90) * 1000
      }
      if (token && digest(token) === accessHash && res.status === 200) acknowledged = true
      return res
    },
    acknowledged: () => acknowledged,
  }
}

// A scoped tool refusal may be a missing page. Never forward its body.
export class UnavailablePage extends Error {}

export async function connectVault(c, session, audit, lifetime) {
  async function check(renew = false) {
    if (lifetime) requireThat(!lifetime.aborted && Date.now() < c.expires * 1000)
    let info = await session.getTokenInfo(false)
    if (lifetime && renew && info.expiresAt?.getTime() <= Date.now() + 60000)
      info = await session.getTokenInfo(true)
    requireThat(
      info.scope === c.scope &&
        info.sub === c.agent &&
        info.iss === c.issuer &&
        [c.issuer, c.issuer + '/'].includes(info.aud) &&
        info.expired === false &&
        info.expiresAt?.getTime() > Date.now() &&
        info.expiresAt.getTime() <= Date.now() + 900000,
    )
  }
  async function rpc(id, method, params) {
    await check(true)
    const res = await session.fetchHandler('/mcp', {
      method: 'POST',
      redirect: 'error',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id, method, params }),
    })
    await check()
    if (id === undefined) return requireThat(res.status === 202)
    requireThat(
      res.status === 200 &&
        !res.redirected &&
        res.headers.get('content-type')?.split(';')[0] === 'application/json',
    )
    if (method === 'tools/call') requireThat(res.headers.get('cache-control') === 'private, no-store')
    const body = await res.json()
    requireThat(equal(body, { jsonrpc: '2.0', id, result: body.result }))
    return body.result
  }
  await check()
  await audit.record('grant-checked')
  const init = await rpc(1, 'initialize', {
    protocolVersion: '2025-11-25',
    capabilities: {},
    clientInfo: { name: 'vault-card', version: '1' },
  })
  requireThat(init.protocolVersion === '2025-11-25' && equal(init.capabilities, { tools: {} }))
  await rpc(undefined, 'notifications/initialized', {})
  const list = await rpc(2, 'tools/list', {})
  requireThat(
    equal(Object.keys(list), ['tools']) &&
      equal(
        list.tools.map((t) => t.name),
        c.names,
      ),
  )
  let id = 3
  return async (tool, rkey) => {
    requireThat(c.names.includes(tool))
    const args = tool === 'read_page' ? { rkey } : {}
    const result = await rpc(id++, 'tools/call', { name: tool, arguments: args })
    if (result?.isError === true) throw new UnavailablePage()
    const text = result.content[0].text
    requireThat(
      typeof text === 'string' &&
        Buffer.byteLength(text) <= 32768 &&
        equal(result, { content: [{ type: 'text', text }] }),
    )
    const data = JSON.parse(text)
    const target = tool === 'list_vaults' ? data.vaults[0] : data
    if (tool === 'list_vaults') requireThat(data.vaults.length === 1)
    requireThat(
      data.incomplete === false &&
        target.incomplete === false &&
        target.authority === c.owner &&
        target.skey === c.skey,
    )
    if (tool === 'read_page')
      requireThat(data.rkey === rkey && Array.isArray(data.blocks) && data.blocks.length <= 64)
    if (tool === 'list_pages') requireThat(Array.isArray(data.pages) && data.pages.length <= 64)
    return text
  }
}

export async function verify(c, session, audit, report = () => {}) {
  const read = await connectVault(c, session, audit)
  let allMatched = true
  for (const pin of c.pages ?? [c]) {
    const text = await read(c.tool, pin.rkey)
    const match = (c.pages ? pageHash(JSON.parse(text)) : digest(text)) === pin.expected
    if (c.tool === 'read_page') report(pin.rkey, match)
    allMatched &&= match
  }
  requireThat(allMatched)
}

// Caller supplies independently reviewed private pins and a trusted local browser opener.
export async function trial(input, openBrowser, confirmKey, report) {
  let audit,
    wire,
    matched = false
  try {
    requireThat(typeof openBrowser === 'function' && typeof confirmKey === 'function')
    const c = plan(input)
    audit = await receipt(c)
    await audit.record('started')
    let approved
    wire = transport(c, () => approved)
    await withGrant(
      c.issuer,
      c.agent,
      c.scope,
      wire.send,
      async (session) => {
        await verify(c, session, audit, report)
        matched = true
      },
      undefined,
      openBrowser,
      c.port,
      async (jkt) => {
        requireThat(!approved && (await confirmKey(jkt)) === true)
        approved = jkt
        return true
      },
    )
  } catch {
    matched = false
  }
  try {
    if (audit) {
      try {
        await audit.record(matched ? 'matched' : 'unavailable')
        await audit.record(wire?.acknowledged() ? 'revoke-acknowledged' : 'revoke-unconfirmed')
      } finally {
        await audit.close()
      }
    }
    if (matched && wire?.acknowledged()) return true
  } catch {
    /* never propagate filesystem paths or SDK diagnostics */
  }
  throw Error('Trial incomplete. Check grant and cleanup privately.')
}

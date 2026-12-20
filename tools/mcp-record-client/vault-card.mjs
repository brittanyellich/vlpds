// Trusted local host only. No CLI, MCP registration, refresh or model output.
import { JoseKey } from '@atproto/oauth-client-node'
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

function plan(input) {
  const c = structuredClone(input)
  requireThat(
    c.enabled === true &&
      c.ownerApproved === true &&
      c.storedLogsChecked === true &&
      c.existingGrants === 'checked' &&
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
  requireThat(
    typeof c.skey === 'string' &&
      key.test(c.skey) &&
      typeof c.expected === 'string' &&
      /^[0-9a-f]{64}$/.test(c.expected),
  )
  requireThat(['metadata', 'page'].includes(c.build))
  const names = c.build === 'page' ? [...metadata, 'read_page'] : metadata
  requireThat(names.includes(c.tool))
  if (c.tool === 'read_page') requireThat(typeof c.rkey === 'string' && key.test(c.rkey))
  else requireThat(c.rkey === undefined)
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

async function receipt(c) {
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
    async record(outcome) {
      const row = {
        trial: c.trial,
        agent: c.agentRef,
        vault: c.vaultRef,
        client: c.clientRef,
        grant: c.grantRef,
        operation: c.tool,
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
function transport(c) {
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
      if (path === '/oauth/par') requireThat(form.get('scope') === c.scope)
      if (path === '/oauth/token') requireThat(!issued && form.get('grant_type') === 'authorization_code')
      if (path === '/mcp') {
        const auth = request.headers.get('authorization')
        requireThat(
          exact &&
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
      if (req.url === c.issuer + '/oauth/token' && res.status === 200) {
        issued = true
        const body = await res.clone().json()
        if (typeof body.access_token === 'string' && body.access_token) accessHash = digest(body.access_token)
        // Keep the cleanup path available even on a mismatched response.
        exact =
          !!accessHash &&
          body.scope === c.scope &&
          body.sub === c.agent &&
          body.token_type === 'DPoP' &&
          Number.isSafeInteger(body.expires_in) &&
          body.expires_in > 0 &&
          body.expires_in <= 14 * 86400
      }
      if (token && digest(token) === accessHash && res.status === 200) acknowledged = true
      return res
    },
    acknowledged: () => acknowledged,
  }
}

async function verify(c, session, audit) {
  async function check() {
    const info = await session.getTokenInfo(false)
    requireThat(
      info.scope === c.scope &&
        info.sub === c.agent &&
        info.iss === c.issuer &&
        [c.issuer, c.issuer + '/'].includes(info.aud) &&
        info.expired === false &&
        info.expiresAt?.getTime() > Date.now() &&
        info.expiresAt.getTime() <= Date.now() + 14 * 86400000,
    )
  }
  async function rpc(id, method, params) {
    await check()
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
  const args = c.tool === 'read_page' ? { rkey: c.rkey } : {}
  const result = await rpc(3, 'tools/call', { name: c.tool, arguments: args })
  const text = result.content[0].text
  requireThat(
    typeof text === 'string' &&
      Buffer.byteLength(text) <= 32768 &&
      equal(result, { content: [{ type: 'text', text }] }),
  )
  const data = JSON.parse(text)
  const target = c.tool === 'list_vaults' ? data.vaults[0] : data
  if (c.tool === 'list_vaults') requireThat(data.vaults.length === 1)
  requireThat(
    data.incomplete === false &&
      target.incomplete === false &&
      target.authority === c.owner &&
      target.skey === c.skey,
  )
  if (c.tool === 'read_page')
    requireThat(data.rkey === c.rkey && Array.isArray(data.blocks) && data.blocks.length <= 64)
  if (c.tool === 'list_pages') requireThat(Array.isArray(data.pages) && data.pages.length <= 64)
  requireThat(digest(text) === c.expected)
  return data
}

// Caller supplies independently reviewed private pins and a trusted local browser opener.
export async function trial(input, openBrowser) {
  await run(input, openBrowser)
  return true
}

// Only the native host supplies these callbacks. The caller never sees the
// thumbprint, start URL, receipt path, token or any SDK object.
export async function isolatedRead(input, request, desk) {
  const c = plan(input)
  const args = c.tool === 'read_page' ? { rkey: c.rkey } : {}
  requireThat(equal(request, { name: c.tool, arguments: args }))
  requireThat(c.ordinaryGrantAbsent === true && c.sharedCallerAccepted === true)
  requireThat(typeof desk.enrol === 'function')
  return run(c, desk.open, desk.enrol)
}

async function run(input, openBrowser, enrol) {
  let output, audit,
    wire,
    matched = false
  try {
    requireThat(typeof openBrowser === 'function')
    const c = plan(input)
    audit = await receipt(c)
    await audit.record('started')
    let key
    if (enrol) {
      key = await JoseKey.generate(['ES256'])
      const { crv, kty, x, y } = key.bareJwk
      requireThat(crv === 'P-256' && kty === 'EC' && x && y)
      const jkt = createHash('sha256').update(JSON.stringify({ crv, kty, x, y })).digest('base64url')
      requireThat(await enrol(jkt) === true)
    }
    wire = transport(c)
    await withGrant(
      c.issuer,
      c.agent,
      c.scope,
      wire.send,
      async (session) => {
        output = await verify(c, session, audit)
        matched = true
      },
      undefined,
      openBrowser,
      c.port,
      key,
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
    if (matched && wire?.acknowledged()) return output
  } catch {
    /* never propagate filesystem paths or SDK diagnostics */
  }
  throw Error('Trial incomplete. Check grant and cleanup privately.')
}

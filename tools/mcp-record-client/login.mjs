import { isDeepStrictEqual } from 'node:util'
import { NodeOAuthClient, buildAtprotoLoopbackClientMetadata, requestLocalLock } from '@atproto/oauth-client-node'
import { Client } from '@modelcontextprotocol/sdk/client/index.js'
import { StreamableHTTPClientTransport, StreamableHTTPError } from '@modelcontextprotocol/sdk/client/streamableHttp.js'
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js'
import { bridge } from './bridge.mjs'
import { createServer } from 'node:http'
import { once } from 'node:events'
import { randomUUID, createHash } from 'node:crypto'
import { pathToFileURL } from 'node:url'

const scope = 'atproto'
function store() {
  const values = new Map()
  return { get: key => values.get(key), set: (key, value) => { values.set(key, value) }, del: key => { values.delete(key) } }
}
// Limit decoded response sizes before OAuth schema validation. No redirects.
export function boundedFetch(base, did, send = fetch) {
  return async (input, init) => {
    const request = new Request(input, { ...init, redirect: 'error' })
    const url = new URL(request.url)
    const plc = url.origin === 'https://plc.directory' && request.method === 'GET' &&
      decodeURIComponent(url.pathname) === '/' + did && !request.headers.has('authorization')
    if (url.origin !== base && !plc) throw new Error('Unexpected OAuth destination')
    let response
    try {
      response = await send(request)
    } catch (error) {
      // Only a public profile GET before response headers. Never classify
      // token exchanges, certificate failures or partial denial bodies here.
      if (url.origin === base && request.method === 'GET' &&
          url.pathname === '/xrpc/com.atproto.repo.getRecord' && !request.headers.has('authorization') &&
          error instanceof TypeError && ['ECONNRESET', 'ETIMEDOUT', 'EAI_AGAIN', 'UND_ERR_CONNECT_TIMEOUT', 'UND_ERR_SOCKET'].includes(error.cause?.code))
        throw new TemporaryProfileFailure('Profile unavailable')
      throw error
    }
    if (!response.body) return response
    // Error pages can exceed the record limit. Only the status is useful here.
    if (url.origin === base && transient(response.status) &&
        (url.pathname === '/mcp' || url.pathname === '/xrpc/com.atproto.repo.getRecord')) {
      void response.body.cancel().catch(() => {})
      return new Response(null, { status: response.status, headers: response.headers })
    }
    const chunks = []
    let size = 0
    for await (const chunk of response.body) {
      size += chunk.byteLength
      if (size > 256 * 1024) throw new Error('Response too large')
      chunks.push(chunk)
    }
    return new Response(Buffer.concat(chunks), { status: response.status, headers: response.headers })
  }
}

export function loopback(callback, fetch, requested = scope, confirmKey) {
  const stateStore = store()
  if (confirmKey) {
    const save = stateStore.set
    stateStore.set = async (id, value) => {
      // The SDK stores its actual key before PAR. Only the RFC 7638 public digest leaves here.
      const { crv, kty, x, y } = value.dpopJwk
      if (crv !== 'P-256' || kty !== 'EC' || !x || !y) throw Error('Unsupported key')
      const jkt = createHash('sha256').update(JSON.stringify({ crv, kty, x, y })).digest('base64url')
      if (await confirmKey(jkt) !== true) throw Error('Approval cancelled')
      save(id, value)
    }
  }
  return new NodeOAuthClient({
    fetch,
    clientMetadata: buildAtprotoLoopbackClientMetadata({ scope: requested, redirect_uris: [callback] }),
    stateStore, sessionStore: store(), requestLock: requestLocalLock,
  })
}

class TemporaryProfileFailure extends Error {}
const transient = status => status === 429 || (status >= 500 && status < 600)

export async function verify(session, base, did, publicFetch = fetch) {
  const token = await session.getTokenInfo('auto')
  if (token.expired || token.sub !== did || token.scope !== scope || token.iss !== base || ![base, base + "/"].includes(token.aud))
    throw new Error('Unexpected grant')
  const endpoint = new URL('/mcp', base)
  const client = new Client({ name: 'vlpds-read-check', version: '1.0.0' })
  try {
    await client.connect(new StreamableHTTPClientTransport(endpoint, {
      fetch(url, init) {
        if (new URL(url).href !== endpoint.href || init.method !== 'POST') throw new Error('Unexpected destination')
        return session.fetchHandler('/mcp', { ...init, redirect: 'error' })
      },
    }))
    const { tools, nextCursor } = await client.listTools()
    if (tools.length !== 1 || tools[0].name !== 'get_record' || nextCursor) throw new Error('Unexpected tool surface')
    const args = { collection: 'app.bsky.actor.profile', rkey: 'self' }
    const result = await client.callTool({ name: 'get_record', arguments: args })
    if (result.isError || result.structuredContent?.uri !== `at://${did}/app.bsky.actor.profile/self` ||
        !result.structuredContent.cid || !result.structuredContent.value) throw new Error('Profile mismatch')
    const url = new URL('/xrpc/com.atproto.repo.getRecord', base)
    url.search = new URLSearchParams({ repo: did, ...args })
    const response = await publicFetch(url, { redirect: 'error' })
    if (transient(response.status)) throw new TemporaryProfileFailure('Profile unavailable')
    if (!response.ok) throw new Error('Profile unavailable')
    const { uri, cid, value } = await response.json()
    if (result.structuredContent.uri !== uri || result.structuredContent.cid !== cid ||
        !value || !isDeepStrictEqual(result.structuredContent.value, value))
      throw new Error('Profile mismatch')
    return result.structuredContent
  } catch (error) {
    if (error instanceof StreamableHTTPError && transient(error.code))
      throw new TemporaryProfileFailure('Profile unavailable')
    throw error
  } finally {
    await client.close()
  }
}

// One login attempt per host. Only a random loopback start link may leave
// the process. Authorization URLs, callback parameters and tokens stay local.
export function sessionReader(begin) {
  let current
  function start() {
    const controller = new AbortController()
    const attempt = { controller }
    current = attempt
    const { promise, resolve } = Promise.withResolvers()
    attempt.pending = promise
    attempt.done = Promise.resolve().then(() => begin(async read => {
      attempt.pending = Promise.resolve({ pending: true })
      // No automatic retries or cached results. The next call verifies from scratch.
      try { await read() } catch (error) {
        if (!(error instanceof TemporaryProfileFailure)) throw error
      }
      attempt.read = read
      if (!controller.signal.aborted) await once(controller.signal, 'abort')
    }, controller.signal, link => {
      if (!/^http:\/\/127\.0\.0\.1:\d+\/[a-f0-9-]{36}$/.test(link)) throw new Error('Invalid local URL')
      resolve({ link })
    })).catch(() => {}).finally(() => {
      resolve(null)
      if (current === attempt) current = undefined
    })
    return attempt
  }
  return {
    async read() {
      const attempt = current ?? start()
      if (!attempt.read) return attempt.pending
      try {
        return await attempt.read()
      } catch (error) {
        if (error instanceof TemporaryProfileFailure) throw error
        attempt.controller.abort()
        await attempt.done
        throw new Error('Session ended')
      }
    },
    async close() {
      const attempt = current
      attempt?.controller.abort()
      await attempt?.done
    },
  }
}

export async function login(base, did, stdio = false) {
  if (!stdio) return authorize(base, did, async read => { await read() })
  const session = sessionReader((use, signal, ready) => authorize(base, did, use, signal, ready))
  const local = bridge(session.read)
  const stopped = new Promise(resolve => { local.onclose = resolve })
  const stop = () => { void local.close() }
  process.once('SIGTERM', stop)
  process.once('SIGINT', stop)
  process.stdin.once('end', stop)
  try {
    await local.connect(new StdioServerTransport())
    await stopped
  } finally {
    await session.close()
    process.off('SIGTERM', stop)
    process.off('SIGINT', stop)
    process.stdin.off('end', stop)
    await local.close()
  }
}

async function authorize(base, did, use, signal, ready) {
  const limited = boundedFetch(base, did)
  const metadata = await limited(base + '/.well-known/oauth-protected-resource/mcp', { redirect: 'error' })
  if (!metadata.ok) throw new Error('Discovery unavailable')
  const doc = await metadata.json()
  if (doc.resource !== base + '/mcp' || doc.authorization_servers?.length !== 1 || doc.authorization_servers[0] !== base)
    throw new Error('Unexpected resource')
  await withGrant(base, did, scope, limited, session => use(() => verify(session, base, did, limited)), signal, ready)
  if (!ready) console.error('Profile URI and CID matched. Local session cleared and revocation requested.')
}

export async function withGrant(base, did, requested, limited, use, signal, ready, port = 0, confirmKey) {
  const server = createServer()
  server.listen(port, '127.0.0.1')
  await once(server, 'listening')
  const origin = 'http://127.0.0.1:' + server.address().port
  const start = '/' + randomUUID()
  try {
    const oauth = loopback(origin + '/callback', limited, requested, confirmKey)
    const auth = await oauth.authorize(did, { scope: requested })
    if (auth.origin !== base) throw new Error('Unexpected authorization server')
    signal?.throwIfAborted()
    const params = await new Promise((resolve, reject) => {
      signal?.addEventListener('abort', () => reject(new Error('Host closed')), { once: true })
      const timer = setTimeout(() => reject(new Error('Login timed out')), 300000)
      server.once('close', () => clearTimeout(timer))
      server.on('request', (req, res) => {
        res.setHeader('Cache-Control', 'no-store')
        res.setHeader('Referrer-Policy', 'no-referrer')
        if (req.method !== 'GET' || req.headers.host !== new URL(origin).host)
          return res.writeHead(403).end()
        if (req.url === start) return res.writeHead(302, { Location: auth.href }).end()
        if (!req.url.startsWith('/callback?')) return res.writeHead(404).end()
        const query = new URL(req.url, origin).searchParams
        if (!query.has('state')) return res.writeHead(400).end()
        res.writeHead(200, { 'Content-Type': 'text/plain' }).end('Return to your assistant for the verification result.')
        clearTimeout(timer)
        resolve(query)
      })
      if (ready) ready(origin + start)
      else console.error('Open locally to approve identity-only access:', origin + start)
    })
    server.close()
    server.closeIdleConnections()
    const { session } = await oauth.callback(params)
    try {
      await use(session)
    } finally {
      await session.signOut()
    }
  } finally {
    if (server.listening) server.close()
    server.closeAllConnections()
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [base, did] = process.argv.slice(2)
  if (!/^https:\/\/[a-z0-9.-]+$/.test(base) || !/^did:plc:[a-z2-7]{24}$/.test(did)) process.exitCode = 2
  else await login(base, did, process.argv[4] === '--stdio').catch(() => {
    console.error('Verification incomplete. Check discovery, consent and connected apps before retrying.')
    process.exitCode = 1
  })
}

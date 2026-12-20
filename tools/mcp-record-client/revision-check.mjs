// Operator-only, one-shot comparison. Never expose the snapshot as tool input.
import { pathToFileURL } from 'node:url'
import { isDeepStrictEqual } from 'node:util'
import { Client } from '@modelcontextprotocol/sdk/client/index.js'
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js'
import { boundedFetch, withGrant } from './login.mjs'
import { plan } from './space-check.mjs'

const tool = 'get_own_document_cid'

export function target(input) {
  const { base, did, scope, targets } = plan(input)
  if (new URL(base).origin !== base || input.space.split('/')[1] !== did || targets.length !== 1)
    throw new Error('Expected one self-owned document')
  const [{ rkey, cid }] = targets
  return Object.freeze({ base, did, scope, rkey, cid })
}

export async function verifyRevision(session, { base, did, scope, rkey, cid }) {
  async function checkGrant(refresh) {
    const info = await session.getTokenInfo(refresh)
    if (info.expired !== false || info.sub !== did || info.scope !== scope || info.iss !== base ||
        ![base, base + '/'].includes(info.aud)) throw new Error('Unexpected revision grant')
  }
  const endpoint = new URL('/mcp', base)
  const client = new Client({ name: 'document-revision-check', version: '1.0.0' })
  try {
    await client.connect(new StreamableHTTPClientTransport(endpoint, {
      async fetch(url, init) {
        if (new URL(url).href !== endpoint.href || init.method !== 'POST') throw new Error('Unexpected destination')
        await checkGrant('auto')
        const response = await session.fetchHandler('/mcp', { ...init, redirect: 'error' })
        // The SDK may have rotated the grant on a 401.
        await checkGrant(false)
        return response
      },
    }))
    const { tools, nextCursor } = await client.listTools()
    if (tools.length !== 1 || tools[0].name !== tool || nextCursor !== undefined)
      throw new Error('Unexpected tool surface')
    const result = await client.callTool({ name: tool, arguments: { rkey } })
    if (result.isError || !isDeepStrictEqual(result.structuredContent, { cid }) ||
        !isDeepStrictEqual(result.content, [{ type: 'text', text: cid }]))
      throw new Error('Revision mismatch')
  } finally {
    await client.close()
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    let raw = ''
    for await (const chunk of process.stdin.setEncoding('utf8')) {
      raw += chunk
      if (raw.length > 65536) throw new Error()
    }
    const check = target(JSON.parse(raw))
    const { base, did, scope } = check
    await withGrant(base, did, scope, boundedFetch(base, did), session => verifyRevision(session, check),
      undefined, link => console.error('Approve only your own records in the selected Space locally:', link))
    console.log('Revision matched. Local session cleared and revocation requested.')
  } catch {
    console.error('Revision check incomplete. Verify the snapshot, consent and connected apps.')
    process.exitCode = 1
  }
}

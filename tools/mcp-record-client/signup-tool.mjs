// Local, opt-in signup handoff. No owner session, account write or callback.
import { Server } from '@modelcontextprotocol/sdk/server/index.js'
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js'
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js'
import { pathToFileURL } from 'node:url'
import { boundedFetch } from './login.mjs'

const name = 'prepare_agent_signup'
const label = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/
const prefix = /^[a-z0-9][a-z0-9-]{1,16}[a-z0-9]$/
const method = 'com.atproto.temp.checkHandleAvailability'
const reply = (text, isError = false) => ({ isError, content: [{ type: 'text', text }] })

export function signupTool({ base, owner, suffix }, send = fetch) {
  if (typeof base !== 'string' || !/^https:\/\/[a-z0-9.-]+$/.test(base) || new URL(base).origin !== base ||
      typeof owner !== 'string' || !/^did:plc:[a-z2-7]{24}$/.test(owner) ||
      typeof suffix !== 'string' || !suffix.startsWith('.') || suffix.length > 189 ||
      !suffix.slice(1).split('.').every(part => label.test(part)) || !/\.[a-z][a-z0-9-]*$/.test(suffix))
    throw new Error('Invalid owner setup')
  const request = boundedFetch(base, owner, send)
  async function get(path) {
    const response = await request(base + path, { signal: AbortSignal.timeout(5000), cache: 'no-store' })
    if (!response.ok) throw new Error()
    return response.json()
  }
  const server = new Server({ name: 'vlpds-signup', version: '1.0.0' }, { capabilities: { tools: {} } })
  server.setRequestHandler(ListToolsRequestSchema, () => ({ tools: [{
    name, description: 'Check one public handle prefix and prepare an owner signup link. No reservation or account creation. Never supply credentials.',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: { type: 'object', properties: { prefix: { type: 'string', pattern: prefix.source } },
      required: ['prefix'], additionalProperties: false },
  }] }))
  server.setRequestHandler(CallToolRequestSchema, async ({ params }) => {
    const args = params.arguments
    if (params.name !== name || !args || Object.keys(args).length !== 1 ||
        typeof args.prefix !== 'string' || !prefix.test(args.prefix))
      return reply('Provide only a lowercase handle prefix of 3–18 characters.', true)
    const handle = args.prefix + suffix
    try {
      const [server, oauth] = await Promise.all([
        get('/xrpc/com.atproto.server.describeServer'), get('/.well-known/oauth-authorization-server'),
      ])
      if (server.did !== 'did:web:' + new URL(base).hostname || oauth.issuer !== base ||
          !Array.isArray(server.availableUserDomains) || !server.availableUserDomains.includes(suffix) ||
          typeof server.inviteCodeRequired !== 'boolean') throw new Error()
      const check = await get('/xrpc/' + method + '?' + new URLSearchParams({ handle }))
      if (check.handle !== handle) throw new Error()
      if (check.result?.$type === method + '#resultUnavailable')
        return reply('Handle unavailable. Check for an existing account before choosing another.', true)
      if (check.result?.$type !== method + '#resultAvailable') throw new Error()
      const url = new URL('/account/agents/signup', base)
      url.search = new URLSearchParams({ owner, handle })
      return reply('Available at check time. Nothing reserved. Review the owner and handle, then enter email and password only on the PDS page. ' + url.href)
    } catch {
      return reply('Could not verify the PDS or handle. No signup link issued.', true)
    }
  })
  return server
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const server = signupTool(JSON.parse(process.env.VLPDS_SIGNUP_CONFIG))
    await server.connect(new StdioServerTransport())
  } catch {
    console.error('Check VLPDS_SIGNUP_CONFIG and the stdio transport.')
    process.exitCode = 1
  }
}

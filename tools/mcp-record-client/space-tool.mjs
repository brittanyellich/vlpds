import { Server } from '@modelcontextprotocol/sdk/server/index.js'
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js'
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js'
import { pathToFileURL } from 'node:url'
import { boundedFetch, withGrant } from './login.mjs'
import { compare, plan } from './space-check.mjs'

const name = 'verify_own_documents'
const reply = (text, isError = false) => ({ isError, content: [{ type: 'text', text }] })

// The host pins the snapshot. The caller can neither supply nor enumerate targets.
export function spaceTool(snapshot, grant = withGrant) {
  const check = plan(snapshot)
  const { base, did, scope } = check
  const server = new Server({ name: 'vlpds-space-check', version: '1' }, { capabilities: { tools: {} } })
  let pending
  let result
  let controller
  function begin() {
    controller = new AbortController()
    const first = Promise.withResolvers()
    pending = first.promise
    let count
    Promise.resolve().then(() => grant(base, did, scope, boundedFetch(base, did), async session => {
      pending = Promise.resolve(reply('Checking the approved snapshot. Retry shortly.'))
      count = await compare(session, check)
    }, controller.signal, link => {
      if (!/^http:\/\/127\.0\.0\.1:\d+\/[a-f0-9-]{36}$/.test(link)) throw new Error()
      first.resolve(reply('Approve reading your own records in the configured Space locally, then retry: ' + link))
    })).then(() => {
      if (count !== check.targets.length) throw new Error()
      result = reply('Verified document CIDs: ' + count)
    }).catch(() => {
      result = reply('Check incomplete. Review consent and the snapshot before retrying.', true)
    }).finally(() => {
      pending = undefined
      first.resolve(result)
    })
  }
  server.setRequestHandler(ListToolsRequestSchema, () => ({ tools: [{
    name, description: 'Check a fixed snapshot of your own Crate documents. Reports a count only. Requires local consent.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  }] }))
  server.setRequestHandler(CallToolRequestSchema, ({params}) => {
    if (params.name !== name || Object.keys(params.arguments ?? {}).length)
      return reply('Only the configured check without arguments is supported.', true)
    if (result) {
      const completed = result
      result = undefined
      return completed
    }
    if (!pending) begin()
    return pending
  })
  server.onclose = () => controller?.abort()
  return server
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const input = process.env.VLPDS_SPACE_SNAPSHOT
    delete process.env.VLPDS_SPACE_SNAPSHOT
    if (!input || input.length > 65536) throw new Error()
    const server = spaceTool(JSON.parse(input))
    process.stdin.once('end', () => void server.close())
    process.once('SIGTERM', () => void server.close())
    await server.connect(new StdioServerTransport())
  } catch {
    console.error('Unable to start the fixed Space check.')
    process.exitCode = 1
  }
}

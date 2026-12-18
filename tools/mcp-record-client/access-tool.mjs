// Offline review of a host-selected snapshot. Never issues a grant or invitation.
import { Server } from '@modelcontextprotocol/sdk/server/index.js'
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js'
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js'
import { pathToFileURL } from 'node:url'

const plc = /^did:plc:[a-z2-7]{24}$/
const crate = /^at:space\/(did:plc:[a-z2-7]{24})\/social\.crate\.experimental\.documents\/[a-zA-Z0-9_-]{1,128}$/
const actions = ['read', 'contribute', 'remove']
const tool = 'preview_crate_access'
const exact = (obj, fields) => obj && typeof obj === 'object' && !Array.isArray(obj) &&
  Object.keys(obj).length === fields.length && fields.every(k => Object.hasOwn(obj, k))
const reject = () => { throw new Error('Invalid access snapshot') }

function validate(snapshot, now) {
  if (!exact(snapshot, ['actor', 'observedAt', 'crates']) ||
      typeof snapshot.actor !== 'string' || !plc.test(snapshot.actor) ||
      !Number.isSafeInteger(snapshot.observedAt) || snapshot.observedAt <= 0 || snapshot.observedAt > now ||
      !Array.isArray(snapshot.crates) || snapshot.crates.length > 64) reject()
  const spaces = new Map()
  for (const row of snapshot.crates) {
    if (!exact(row, ['space', 'invitation', 'listing', 'writeReported']) ||
        typeof row.space !== 'string' || !crate.test(row.space) || spaces.has(row.space) ||
        !['accepted', 'pending', 'expired', 'unknown'].includes(row.invitation) ||
        !['observed', 'denied', 'unknown'].includes(row.listing) ||
        ![true, false, null].includes(row.writeReported)) reject()
    spaces.set(row.space, { ...row, authority: crate.exec(row.space)[1] })
  }
  return spaces
}

function review(row, action) {
  if (action === 'remove') return 'Review membership, outstanding invites and app grants with the authority.'
  if (row.invitation === 'pending' || row.invitation === 'expired')
    return 'Reconcile invitation and observed access before considering another invite.'
  if (row.listing !== 'observed') return 'Verify access with the authority before requesting a change.'
  if (action === 'read') return 'Listing observed. Verify the intended record separately.'
  return row.writeReported === true
    ? 'Write permission reported. Verify the intended operation separately.'
    : 'Review the required contribution permission with the authority.'
}

export function accessTool(snapshot, clock = Date.now) {
  const spaces = validate(snapshot, clock())
  const { actor, observedAt } = snapshot
  const server = new Server({ name: 'vlpds-access-preview', version: '1.0.0' }, { capabilities: { tools: {} } })
  server.setRequestHandler(ListToolsRequestSchema, () => ({ tools: [{
    name: tool,
    description: 'Review a partial Crate snapshot for the configured agent. No arguments lists observations. Provide a listed Space URI and action for a review. No changes.',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: { type: 'object', properties: { space: { type: 'string' }, action: { type: 'string', enum: actions } },
      additionalProperties: false },
  }] }))
  server.setRequestHandler(CallToolRequestSchema, ({ params }) => {
    const args = params.arguments ?? {}
    const list = exact(args, [])
    if (params.name !== tool || (!list && !(exact(args, ['space', 'action']) &&
        spaces.has(args.space) && actions.includes(args.action))))
      return { isError: true, content: [{ type: 'text', text: 'Use a listed Space and supported action together.' }] }
    const age = clock() - observedAt
    const stale = age < 0 || age >= 15 * 60 * 1000
    const report = { actor, observedAt, stale, coverage: 'Selected Crate Spaces only. No OAuth or other app grants verified.' }
    if (list) report.crates = [...spaces.values()]
    else {
      report.crate = spaces.get(args.space)
      report.action = args.action
      report.next = stale ? 'Refresh observations before review.' : review(report.crate, args.action)
    }
    return { content: [{ type: 'text', text: JSON.stringify(report) }] }
  })
  return server
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const snapshot = JSON.parse(process.env.VLPDS_CRATE_ACCESS)
    await accessTool(snapshot).connect(new StdioServerTransport())
  } catch {
    console.error('Check VLPDS_CRATE_ACCESS and the stdio transport.')
    process.exitCode = 1
  }
}

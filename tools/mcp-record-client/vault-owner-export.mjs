// Independent owner projection. No MCP calls or serialized sessions.
import { isDeepStrictEqual as equal } from 'node:util'
import { LtHash } from '@atproto/space'
import { cidForLex } from '@atproto/lex-cbor'
import { jsonToLex } from '@atproto/lex-json'
import { ownerPins } from './vault-snapshot.mjs'

const collections = ['ink.fieldnotes.page', 'ink.fieldnotes.block']
const did = s => typeof s === 'string' && /^did:plc:[a-z2-7]{24}$/.test(s)
const key = s => typeof s === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(s)
const rev = s => typeof s === 'string' && /^[234567abcdefghijklmnopqrstuvwxyz]{13}$/.test(s)
function check(ok) { if (!ok) throw Error('Incomplete owner snapshot') }

export function ownerPlan(c) {
  check(did(c.owner) && key(c.skey) && did(c.agent) && c.agent !== c.owner)
  check(Array.isArray(c.roster) && c.roster.length <= 128 && c.roster.every(did) &&
    new Set(c.roster).size === c.roster.length && c.roster.includes(c.agent) && !c.roster.includes(c.owner))
  check(Array.isArray(c.selected) && c.selected.length >= 1 && c.selected.length <= 6 &&
    c.selected.every(key) && new Set(c.selected).size === c.selected.length)
  return { space: 'at:space/' + c.owner + '/ink.fieldnotes.vault/' + c.skey,
    scope: 'atproto space:ink.fieldnotes.vault?authority=' + c.owner + '&skey=' + c.skey + '&action=read' }
}

// listMembers and listWriters return a cursor even on the last nonempty
// page. listRecords may also stop early at its byte budget.
async function drain(fetchPage, field, cursorFor, cap, limit) {
  const result = [], seen = new Set()
  let cursor
  for (;;) {
    const page = await fetchPage({ limit, ...(cursor ? { cursor } : {}) })
    const rows = page[field]
    check(Array.isArray(rows) && rows.length <= limit && rows.length + result.length <= cap)
    result.push(...rows)
    if (!Object.hasOwn(page, 'cursor')) {
      check(field === 'records' ? rows.length < limit : !rows.length)
      return result
    }
    check(rows.length && typeof page.cursor === 'string' && page.cursor.length > 0 &&
      page.cursor === cursorFor(rows.at(-1)) && !seen.has(page.cursor))
    cursor = page.cursor
    seen.add(cursor)
  }
}

async function inventory(c, api, space, stage) {
  stage.code = 'policy'
  const info = await api.policy()
  check(info.space === space && info.policy.$type === 'com.atproto.memberspace.policy' &&
    info.policy.publicRead === false && info.policy.publicWrite === false)
  stage.code = 'membership'
  const members = await drain(api.members, 'members', m => m.did, c.roster.length + 1, 32)
  const audience = new Set(), writers = new Set([c.owner])
  for (const m of members) {
    check(did(m.did) && !audience.has(m.did) && typeof m.read === 'boolean' && typeof m.write === 'boolean')
    check(m.did === c.owner || c.roster.includes(m.did))
    audience.add(m.did)
    if (m.write) writers.add(m.did)
  }
  check(members.some(m => m.did === c.agent && m.read))
  stage.code = 'writers'
  const repos = await drain(api.writers, 'repos', w => w.spaceRev, 256, 32)
  let spaceRev = ''
  const seen = new Set()
  for (const w of repos) {
    check(did(w.repo) && !seen.has(w.repo) && rev(w.spaceRev) && w.spaceRev > spaceRev)
    seen.add(w.repo)
    spaceRev = w.spaceRev
    if (w.$type === 'com.atproto.space.defs#repoRemoved') continue
    check(w.$type === 'com.atproto.space.defs#repoWrite' && rev(w.repoRev) &&
      typeof w.data?.$bytes === 'string' && writers.delete(w.repo))
  }
  // Never infer that a missing repo is an empty one.
  check(!writers.size && spaceRev)
  return { members, policy: info.policy, repos, spaceRev }
}

async function scan(c, api, stage) {
  const { space } = ownerPlan(c)
  const before = await inventory(c, api, space, stage)
  stage.code = 'changed'
  check(before.spaceRev === api.spaceRev)
  stage.code = 'records'
  const records = []
  let count = 0
  for (const w of before.repos) {
    if (w.$type !== 'com.atproto.space.defs#repoWrite') continue
    const repo = w.repo
    const list = (opts, limit) => drain(q => api.records({ repo, ...opts, ...q }), 'records',
      row => space + '/' + repo + '/' + row.collection + '/' + row.rkey, 2048, limit)
    // Reconcile every path, including other collections, without their values.
    const index = await list({ excludeValues: true }, 100)
    count += index.length
    check(count <= 2048)
    const hash = new LtHash(), paths = new Map()
    for (const row of index) {
      const { collection, rkey, cid } = row
      check(!Object.hasOwn(row, 'value') && typeof collection === 'string' &&
        /^[a-zA-Z0-9.-]{1,317}$/.test(collection) && typeof rkey === 'string' &&
        /^[a-zA-Z0-9._~:-]{1,512}$/.test(rkey) && typeof cid === 'string' && /^b[a-z2-7]{10,128}$/.test(cid))
      const path = collection + '/' + rkey
      check(!paths.has(path))
      paths.set(path, cid)
      hash.add(path + '/' + cid)
    }
    check(Buffer.from(hash.digest()).toString('base64').replace(/=+$/, '') === w.data.$bytes)
    for (const collection of collections) {
      for (const row of await list({ collection }, 8)) {
        const { rkey, value, cid } = row
        const path = collection + '/' + rkey
        check(key(rkey) && row.collection === collection && value.$type === collection &&
          paths.has(path) && paths.get(path) === cid && String(await cidForLex(jsonToLex(value))) === cid)
        paths.delete(path)
        records.push({ repo, cid, rkey, value })
      }
      for (const path of paths.keys()) check(!path.startsWith(collection + '/'))
    }
  }
  const after = await inventory(c, api, space, stage)
  stage.code = 'changed'
  check(equal(before, after))
  stage.code = 'records'
  const pins = ownerPins({ authority: c.owner, skey: c.skey, complete: true, records }, c.selected)
  return { spaceRevBefore: before.spaceRev, spaceRevAfter: after.spaceRev, pages: pins }
}

class Refusal extends Error {
  constructor(code) {
    super('Owner snapshot refused')
    this.code = code
  }
}

// Never surface transport, SDK, or record-provided error text or codes.
export function refusalCode(error) {
  return error instanceof Refusal ? error.code : 'grant'
}

export async function exportPins(c, api) {
  const stage = { code: 'grant' }
  try { return await scan(c, api, stage) }
  catch { throw new Refusal(stage.code) }
}

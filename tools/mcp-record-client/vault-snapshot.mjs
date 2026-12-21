// Offline only. The operator supplies a complete, independently authenticated
// FieldNotes export, never an agent MCP response. Output contains no page text.
import { createHash } from 'node:crypto'

const did = /^did:plc:[a-z2-7]{24}$/
const key = /^[A-Za-z0-9_-]{1,128}$/
function check(ok) {
  if (!ok) throw Error('Incomplete owner snapshot')
}
function compare(a,b) { return a < b ? -1 : a > b ? 1 : 0 }

// Match the server's JSON projection independently of object insertion order.
export function pageHash(page) {
  const json = JSON.stringify(page, (_, value) =>
    value && typeof value === 'object' && !Array.isArray(value)
      ? Object.fromEntries(Object.keys(value).sort().map(k => [k,value[k]])) : value)
  check(Buffer.byteLength(json) <= 32768)
  return createHash('sha256').update(json).digest('hex')
}

export function ownerPins({authority, skey, complete, records}, selected) {
  check(complete === true && typeof authority === 'string' && did.test(authority) &&
    typeof skey === 'string' && key.test(skey) && Array.isArray(records) && records.length <= 2048)
  check(Array.isArray(selected) && selected.length >= 1 && selected.length <= 6 &&
    new Set(selected).size === selected.length && selected.every(k => typeof k === 'string' && key.test(k)))
  const pages = new Map(), blocks = new Map(), seen = new Set()
  const order = (a,b) => compare(a.value.clock,b.value.clock) ||
    compare(a.value.updatedAt,b.value.updatedAt) || compare(a.repo,b.repo)
  for (const row of records) {
    const {repo,cid,rkey,value:v} = row
    check(typeof repo === 'string' && did.test(repo) && typeof rkey === 'string' && key.test(rkey) &&
      typeof cid === 'string' && /^b[a-z2-7]{10,128}$/.test(cid) &&
      Number.isSafeInteger(v.clock) && v.clock >= 0 &&
      typeof v.updatedAt === 'string' && Number.isFinite(Date.parse(v.updatedAt)) &&
      typeof v.pos === 'string' && /^[A-Za-z0-9]{1,128}$/.test(v.pos) &&
      (v.deleted === undefined || typeof v.deleted === 'boolean'))
    const page = v.$type === 'ink.fieldnotes.page'
    check(page || (v.$type === 'ink.fieldnotes.block' && typeof v.page === 'string' && key.test(v.page)))
    const identity = JSON.stringify([repo,v.$type,rkey])
    check(!seen.has(identity))
    seen.add(identity)
    const map = page ? pages : blocks
    if (!map.has(rkey) || order(row,map.get(rkey)) > 0) map.set(rkey,row)
  }
  const source = ({repo,cid}) => ({repo,cid})
  return selected.map(rkey => {
    const page = pages.get(rkey)
    check(page && !page.value.deleted && typeof page.value.title === 'string' &&
      Buffer.byteLength(page.value.title) <= 3000)
    const items = [...blocks.values()].filter(row => !row.value.deleted && row.value.page === rkey)
    check(items.length <= 64)
    items.sort((a,b) => compare(a.value.pos,b.value.pos) || compare(a.rkey,b.rkey))
    const projected = items.map(row => {
      const {kind,indent = 0,text,checked} = row.value
      check(typeof kind === 'string' && Buffer.byteLength(kind) <= 64 &&
        Number.isInteger(indent) && indent >= 0 && indent <= 8 &&
        (text === undefined || typeof text === 'string') &&
        (checked === undefined || typeof checked === 'boolean'))
      return {rkey:row.rkey, source:source(row), kind, indent,
        ...(text === undefined ? {textMissing:true} : {text}), ...(checked === undefined ? {} : {checked})}
    })
    return {rkey,expected:pageHash({authority,skey,rkey,title:page.value.title,source:source(page),
      blocks:projected,incomplete:false})}
  })
}

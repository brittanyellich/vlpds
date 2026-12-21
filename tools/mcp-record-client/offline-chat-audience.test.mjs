// Synthetic contract only. No transport, credentials, real identities or wake.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { cidForLex } from '@atproto/lex-cbor'

const did = letter => 'did:plc:' + letter.repeat(24)
const [owner, first, second, outsider] = ['a','b','c','d'].map(did)
const vault = key => 'at:space/' + owner + '/ink.fieldnotes.vault/' + key
const group = vault('group'), direct = vault('direct')
const message = 'ink.fieldnotes.message'
const custom = '3aaaaaaaaaaab'
const key = '3aaaaaaaaaaac'
const address = (space, writer, rkey = key) => space + '/' + writer + '/' + message + '/' + rkey
const canary = 'untrusted text'
const time = '2026-01-01T00:00:00.000Z'

async function row(space, writer, channel, text) {
  const value = { $type:message, channel, text, createdAt:time }
  return { uri:address(space,writer), value, cid:String(await cidForLex(value)) }
}

// The simulated store, not the hint, supplies authenticated repository identity.
// Each directory entry is an authoritative snapshot including its generation.
async function fixture() {
  const rooms = new Map([
    [group, { readers:[owner,first,second], writers:[owner,first,second] }],
    [direct, { readers:[owner,first], writers:[owner,first] }],
  ])
  for (const room of rooms.values()) Object.assign(room,{
    generation:1, publicRead:false, publicWrite:false, channels:new Set(['general',custom]),
  })
  const records = new Map()
  for (const [space,writer,channel] of [[group,first,custom],[group,second,custom],[direct,first,'general']]) {
    const record = await row(space,writer,channel,canary + records.size)
    records.set(record.uri, record)
  }
  const pin = (space,writer,channel) => ({
    space,writer,channel,rkey:key,uri:address(space,writer),cid:records.get(address(space,writer)).cid,
  })
  return { rooms,records,pin }
}

function requireMatch(ok) { if (!ok) throw Error('Unavailable') }

// An explicit recipient set is required for a restricted conversation. A
// different channel inside a larger vault cannot make a conversation private.
async function exact(store, grant, target, beforeRelease = () => {}) {
  try {
    const {space, reader, audience, generation} = structuredClone(grant)
    const {writer, channel, uri, cid, rkey} = structuredClone(target)
    requireMatch(space === target.space && typeof rkey === 'string' && /^[2-7a-z]{13}$/.test(rkey) &&
      uri === address(space,writer,rkey))
    const current = () => {
      const room = store.rooms.get(space)
      requireMatch(room.generation === generation && room.publicRead === false && room.publicWrite === false)
      requireMatch(room.readers.includes(reader) && room.writers.includes(writer))
      requireMatch(room.channels.has(channel))
      requireMatch(room.readers.length === audience.length && new Set(room.readers).size === audience.length &&
        new Set(audience).size === audience.length && audience.every(d => room.readers.includes(d)))
      const entry = store.records.get(uri)
      requireMatch(entry.uri === uri && entry.cid === cid)
      return entry
    }
    const record = structuredClone(current())
    const value = record.value
    requireMatch(value.$type === message && value.channel === channel &&
      typeof value.text === 'string' && value.text.length > 0 && Buffer.byteLength(value.text) <= 8000 &&
      String(await cidForLex(value)) === cid)
    await beforeRelease()
    current()
    return {writer,uri,cid,text:value.text}
  } catch {
    throw Error('Unavailable')
  }
}
const groupGrant = {space:group, reader:second, audience:[owner,first,second], generation:1}
const directGrant = {space:direct, reader:first, audience:[owner,first], generation:1}

test('same key across writers and vaults resolves only the exact pinned message',async()=>{
  const s = await fixture()
  for (const [i,grant,writer,channel] of [[0,groupGrant,first,custom],[1,groupGrant,second,custom],[2,directGrant,first,'general']]) {
    const pin = s.pin(grant.space,writer,channel)
    const result = await exact(s,grant,{...pin,author:outsider})
    assert.deepEqual(result,{writer,uri:pin.uri,cid:pin.cid,text:canary+i})
  }
})

test('a channel label cannot narrow a vault or substitute for a separate direct vault',async()=>{
  const s = await fixture()
  const g = s.pin(group,first,custom), d = s.pin(direct,first,'general')
  for (const [grant,pin] of [
    [{...groupGrant,audience:[owner,first]},g], [{...directGrant,reader:second},d],
    [groupGrant,d], [directGrant,g], [groupGrant,{...g,writer:second}],
    [groupGrant,{...g,rkey:'3aaaaaaaaaaad'}], [groupGrant,{...g,cid:d.cid}], [groupGrant,{...g,channel:'general'}],
    [groupGrant,{...g,uri:g.uri.replace(message,'ink.fieldnotes.page')}],
  ]) await assert.rejects(exact(s,grant,pin),{message:'Unavailable'})
})

for(const [reason,change] of Object.entries({
  'reader removed': r=>r.readers.pop(),
  'writer removed': r=>r.writers.splice(1,1),
  'audience widened': r=>r.readers.push(outsider),
  'public read': r=>r.publicRead=true,
  'public write': r=>r.publicWrite=true,
  'removed and rejoined': r=>r.generation++,
  'channel hidden': r=>r.channels.delete(custom),
  'message removed': (_,s,p)=>s.records.delete(p.uri),
  'message replaced': (_,s,p)=>s.records.get(p.uri).cid='different',
  'directory unavailable': (_,s)=>s.rooms.clear(),
  'private upstream error': ()=>{throw Error(canary)},
})) test('no release after '+reason,async()=>{
  const s=await fixture(), pin=s.pin(group,first,custom)
  let reached=false
  await assert.rejects(exact(s,groupGrant,pin,()=>{
    reached=true
    change(s.rooms.get(group),s,pin)
  }),{message:'Unavailable'})
  assert.ok(reached)
})

test('do not trust text when the repository value fails the pinned CID check',async()=>{
  const s=await fixture(), pin=s.pin(group,first,custom)
  s.records.get(pin.uri).value.text='substitution'
  await assert.rejects(exact(s,groupGrant,pin),{message:'Unavailable'})
})

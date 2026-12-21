// Model only. The trusted source supplies a complete, generation-bound snapshot.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { fixtureState, hintBox, unreadBox, actionBox } from './test/fixtures/offline-chat/offline-chat-state.mjs'

const [reader, writer, other] = ['a','b','c'].map(x => 'did:plc:' + x.repeat(24))
const vault = 'at:space/' + reader + '/ink.fieldnotes.vault/example'
const channel = 'general'
const collection = 'ink.fieldnotes.message'
const message = {vault, channel, writer, collection, rkey:'3aaaaaaaaaaab', cid:'synthetic-revision-1'}
const event = {space:vault, update:{$type:'com.atproto.space.defs#repoWrite'}}
const identity = row => JSON.stringify([row.vault,row.writer,row.collection,row.rkey])
const revision = row => JSON.stringify([identity(row),row.cid])

function source() {
  return {
    generation:'first', sequence:1, private:true, readers:[reader,writer,other],
    writers:[writer,other], visible:true, complete:true,
    records:[{...message}], approved:new Set([revision(message)]), effects:[],
  }
}

function boot(src, state=fixtureState()) {
  const binding = {reader,vault,channel,generation:src.generation}
  const capability = Symbol()
  const eligible = () => src.private && src.visible && binding.generation === src.generation &&
    src.readers.length === 3 && [reader,writer,other].every(x => src.readers.includes(x))
  const inbox = unreadBox({state,binding,current:eligible})
  let applied
  const current = row => eligible() && src.complete && applied === src.sequence &&
    src.approved.has(revision(row)) && src.writers.includes(row.writer) &&
    src.records.some(r => r.channel === channel && revision(r) === revision(row))
  const claims = actionBox({state,binding,current,verify:(id,row) => src.verify?.(id,row) === true})
  const hints = hintBox({state,binding,capability,async reconcile(ticket) {
    if (!eligible() || !src.complete) return false
    const sequence = src.sequence
    const fresh = () => ticket.current() && eligible() && src.complete && sequence === src.sequence
    const rows = new Map()
    const incoming = structuredClone(src.records).filter(r => r.vault === vault &&
      r.channel === channel && r.collection === collection && r.writer !== reader)
    for (let offset=0; offset<incoming.length; offset+=50) {
      src.onPage?.(offset)
      if (!fresh()) return false
      for (const row of incoming.slice(offset,offset+50)) {
        const key = identity(row)
        if (!src.writers.includes(row.writer) ||
            (rows.has(key) && rows.get(key).cid !== row.cid)) return false
        rows.set(key,row)
      }
    }
    const verified = [...rows.values()]
    if (!inbox.apply({sequence,complete:true,rows:verified,current:fresh})) return false
    applied = sequence
    src.afterApply?.()
    // Replay the entire verified set, even items already marked read.
    for (const row of verified) {
      if (!src.approved.has(revision(row))) continue
      if (!fresh() || !current(row)) return false
      const result = await claims.run(row, async id => {
        src.afterClaim?.()
        if (!fresh() || !current(row)) return false
        src.effects.push(id)
        return src.outcome?.(id) ?? true
      })
      if (result === 'stale' || !fresh()) return false
    }
    return fresh()
  }})
  hints.gap()
  return { state, inbox, claims, notify:()=>hints.accept(capability,event),
    scan:()=>hints.heartbeat(), restart:()=>boot(src,structuredClone(state)) }
}

test('a restart after inbox commit recovers the owed effect even when marked read', async () => {
  const src = source()
  const first = boot(src)
  src.afterApply = () => { throw Error('interrupted') }
  assert.equal(await first.scan(),'pending')
  assert.equal(first.inbox.markRead(message),true)
  assert.equal(first.state.actions.size,0)
  delete src.afterApply
  const next = first.restart()
  assert.equal(await next.scan(),'settled')
  assert.deepEqual(next.inbox.unread(),[])
  next.notify()
  next.notify()
  await Promise.all([next.scan(),next.scan()])
  assert.equal(next.state.actions.size,1)
  assert.equal(src.effects.length,1)
})

test('a restart immediately after claim leaves manual review and no dispatch', async () => {
  const src = source()
  const first = boot(src)
  let image
  src.afterClaim = () => {
    image = structuredClone(first.state)
    throw Error('interrupted')
  }
  await first.scan()
  delete src.afterClaim
  const second = boot(src,image)
  assert.equal(await second.scan(),'settled')
  assert.equal(second.claims.pending().length,1)
  assert.equal(src.effects.length,0)
  src.generation = 'second'
  const third = second.restart()
  await third.scan()
  assert.deepEqual(third.claims.pending(),[])
  assert.equal(third.state.actions.size,1)
  assert.equal(src.effects.length,0)
})

test('an ambiguous effect needs independent confirmation and is never repeated', async () => {
  const src = source()
  src.outcome = () => false
  const first = boot(src)
  await first.scan()
  const next = first.restart()
  await next.scan()
  const [{id,row}] = next.claims.pending()
  assert.equal(next.claims.confirm(id,row),false)
  src.verify = (key,r) => key === id && r.cid === message.cid
  assert.equal(next.claims.confirm(id,row),true)
  assert.deepEqual(next.claims.pending(),[])
  assert.equal(src.effects.length,1)
})

test('filter before paging, preserve writer identity and reject an interrupted second page', async () => {
  const src = source()
  const second = {...message,writer:other}
  src.approved.add(revision(second))
  src.records.push(second,...Array.from({length:49},(_,i)=>({...message,rkey:'synthetic-'+i})),
    {...message,writer:reader},{...message,vault:vault+'2'},{...message,channel:'other'},{...message})
  const run = boot(src)
  src.onPage = offset => { if (offset) src.complete=false }
  assert.equal(await run.scan(),'pending')
  assert.equal(run.state.actions.size,0)
  assert.deepEqual(run.inbox.unread(),[])
  delete src.onPage
  src.complete=true
  assert.equal(await run.scan(),'settled')
  assert.equal(run.inbox.unread().length,51)
  assert.equal(new Set(src.effects).size,2)
})

test('a changed ticket, permission, source revision or audience prevents claims', async () => {
  for (const change of [
    (s,r)=>r.notify(), s=>s.writers=[], s=>s.readers.pop(),
    s=>s.sequence++, s=>s.records[0].cid='replacement', s=>s.private=false,
    s=>s.visible=false, s=>s.generation='new',
  ]) {
    const src = source()
    const run = boot(src)
    src.afterApply = () => change(src,run)
    assert.equal(await run.scan(),'pending')
    assert.equal(run.state.actions.size,0)
  }
})

test('edits cannot acquire old authorization or cause a second action', async () => {
  const src = source()
  const run = boot(src)
  src.records[0].cid='synthetic-revision-2'
  await run.scan()
  assert.equal(src.effects.length,0)
  for (const cid of ['synthetic-revision-2','synthetic-revision-3']) {
    src.sequence++
    src.records[0].cid=cid
    src.approved.add(revision(src.records[0]))
    run.notify()
    assert.equal(await run.scan(),'settled')
  }
  assert.equal(src.effects.length,1)
})

test('a different channel suppresses replay without inheriting pending claim details', async () => {
  const state = fixtureState()
  const open = room => actionBox({
    state, binding:{reader,vault,channel:room,generation:'first'},
    current:()=>true, verify:()=>true,
  })
  const original = open(channel)
  assert.equal(await original.run(message,async ()=>false),'uncertain')
  const [{id,row}] = original.pending()
  const moved = {...message,channel:'elsewhere',cid:'synthetic-revision-2'}
  const second = open(moved.channel)
  let effects = 0
  assert.equal(await second.run(moved,async ()=>{ effects++; return true }),'uncertain')
  assert.equal(effects,0)
  assert.equal(state.actions.size,1)
  assert.deepEqual(second.pending(),[])
  assert.equal(second.confirm(id,moved),false)
  assert.equal(original.confirm(id,row),true)
})

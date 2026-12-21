// Offline model only. Maps survive client reconstruction, not process exit.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { cidForLex } from '@atproto/lex-cbor'

const did = c => 'did:plc:' + c.repeat(24)
const space = 'at:space/' + did('a') + '/ink.fieldnotes.vault/'
const message = 'ink.fieldnotes.message'
const input = { vault:space+'one', writer:did('b'), channel:'general', text:'synthetic 🧭' }
const cid = async value => String(await cidForLex(value))
const segments = new Intl.Segmenter('en', { granularity:'grapheme' })
function check(ok) { if (!ok) throw Error('Unavailable') }

function fixture() {
  return {
    policy:{ writer:input.writer, vault:input.vault, channel:input.channel, generation:1,
      private:true, writable:true, visible:true },
    journal:new Map(), records:new Map(), writes:0, attempts:0,
  }
}

function client(db) {
  // Policy generation covers audience, membership and channel lifecycle.
  function authorize(intent) {
    const p = db.policy
    check(p && p.private && p.visible && p.writable && p.writer === intent.writer &&
      p.vault === intent.vault && p.channel === intent.channel && p.generation === intent.generation)
  }
  return async (operation, request, { beforeCommit, afterCommit, beforeRelease } = {}) => {
    const { vault, writer, channel, text } = request
    check(typeof text === 'string' && text.isWellFormed() && text.trim() &&
      Buffer.byteLength(text) <= 8000 && [...segments.segment(text)].length <= 2000)
    const generation = db.policy?.generation
    const terms = { vault, writer, channel, generation }
    authorize(terms)
    const binding = await cid({ ...terms, text })
    // Model a durable insert-if-absent before attempting any external effect.
    if (!db.journal.has(operation)) {
      const rkey = ['3aaaaaaaaaaac','3aaaaaaaaaaad'][db.journal.size]
      check(rkey)
      const uri = [vault,writer,message,rkey].join('/')
      const value = { $type:message, channel, text, createdAt:'2026-01-01T00:00:00.000Z' }
      db.journal.set(operation, Object.freeze({ binding, uri, value:Object.freeze(value), ...terms }))
    }
    const intent = db.journal.get(operation)
    check(binding === intent.binding)
    const expected = await cid(intent.value)
    if (!intent.attempted) {
      await beforeCommit?.()
      authorize(intent)
      if (db.journal.get(operation) === intent) {
        db.journal.set(operation, Object.freeze({ ...intent, attempted:true }))
        db.attempts++
        // Atomic create-only. A collision on the first attempt is never ours.
        if (db.records.has(intent.uri)) {
          db.journal.set(operation, { ...intent, attempted:true, collision:true })
          throw Error('Unavailable')
        }
        db.records.set(intent.uri, intent.value)
        db.writes++
        await afterCommit?.()
      }
    }
    // Unknown outcome is read-only reconciliation, never a second create.
    authorize(intent)
    const observed = db.records.get(intent.uri)
    check(!db.journal.get(operation).collision && observed && await cid(observed) === expected)
    await beforeRelease?.()
    authorize(intent)
    check(db.records.get(intent.uri) === observed)
    return 'confirmed'
  }
}

test('lost response and reconstructed client reconcile without another write', async () => {
  const db = fixture()
  await assert.rejects(client(db)('one',input,{ afterCommit() { throw Error('offline') } }), /offline/)
  assert.equal(await client(db)('one',input),'confirmed')
  assert.equal(db.attempts,1)
  assert.equal(db.writes,1)
})
test('concurrent repeats share one create, distinct intents can repeat text', async () => {
  const db = fixture()
  const results = await Promise.all(Array.from({length:20}, () => client(db)('one',input)))
  assert.ok(results.every(x => x === 'confirmed'))
  assert.equal(db.attempts,1)
  await client(db)('two',input)
  assert.equal(db.records.size,2)
})
for (const change of [{text:'other'},{channel:'3aaaaaaaaaaab'},{vault:space+'two'},{writer:did('c')}]) {
  test('refuse operation reuse with changed '+Object.keys(change)[0], async () => {
    const db = fixture()
    await client(db)('one',input)
    Object.assign(db.policy,change)
    await assert.rejects(client(db)('one',{...input,...change}), /^Error: Unavailable$/)
    assert.equal(db.attempts,1)
  })
}
test('same-key decoys cannot confirm a missing or replaced record', async () => {
  const db = fixture()
  await client(db)('one',input)
  const {uri,value} = db.journal.get('one')
  db.records.set(uri.replace(input.vault,space+'two'),value)
  db.records.set(uri.replace(input.writer,did('c')),value)
  db.records.delete(uri)
  await assert.rejects(client(db)('one',input), /Unavailable/)
  db.records.set(uri,{...value,text:'replacement'})
  await assert.rejects(client(db)('one',input), /Unavailable/)
  assert.equal(db.attempts,1)
})
test('even an identical first-create collision stays refused', async () => {
  const db = fixture()
  const beforeCommit = () => {
    const {uri,value} = db.journal.get('one')
    db.records.set(uri,value)
  }
  await assert.rejects(client(db)('one',input,{beforeCommit}), /Unavailable/)
  await assert.rejects(client(db)('one',input), /Unavailable/)
  assert.equal(db.writes,0)
})
for (const stage of ['beforeCommit','beforeRelease']) {
  test('audience generation changes at '+stage+' close the operation', async () => {
    const db = fixture()
    await assert.rejects(client(db)('one',input,{[stage]() { db.policy.generation++ }}), /Unavailable/)
    await assert.rejects(client(db)('one',input), /Unavailable/)
    assert.equal(db.writes,stage === 'beforeCommit' ? 0 : 1)
  })
}
test('unknown policy, public exposure, revoked writer or hidden channel refuse recovery', async () => {
  for (const patch of [null,{private:false},{writable:false},{visible:false}]) {
    const db = fixture()
    await client(db)('one',input)
    db.policy = patch && {...db.policy,...patch}
    await assert.rejects(client(db)('one',input), /Unavailable/)
    assert.equal(db.attempts,1)
  }
})
test('reject blank, malformed, oversized text before journaling', async () => {
  const db = fixture()
  for (const text of [' ', '\ud800', 'x'.repeat(2001), '👩‍🚀'.repeat(800)]) {
    await assert.rejects(client(db)('one',{...input,text}), /^Error: Unavailable$/)
  }
  assert.equal(db.journal.size,0)
})
test('interrupted after claiming but before create stays uncertain', async () => {
  const db = fixture()
  const beforeCommit = () => {
    db.records.has = () => { throw Error('offline') }
  }
  await assert.rejects(client(db)('one',input,{beforeCommit}), /offline/)
  delete db.records.has
  await assert.rejects(client(db)('one',input), /Unavailable/)
  assert.equal(db.attempts,1)
  assert.equal(db.writes,0)
})

// Synthetic snapshots only. Sequence numbers represent fixture ingestion order,
// not a FieldNotes schema, author-supplied timestamp or proposed sync protocol.
import assert from 'node:assert/strict'
import { test } from 'node:test'

const owner = 'did:plc:' + 'a'.repeat(24)
const writers = ['b', 'c'].map(letter => 'did:plc:' + letter.repeat(24))
const vault = skey => `at:space/${owner}/ink.fieldnotes.vault/${skey}`
const target = { vault: vault('alpha'), channel: 'general' }
const other = { ...target, vault: vault('beta') }
const collection = 'ink.fieldnotes.message'
const pageSize = 50

function message(sequence, overrides = {}) {
  return {
    ...target, collection, sequence, writer: writers[sequence % 2],
    rkey: 'msg-' + Math.floor(sequence / 2), ...overrides,
  }
}

// Writers independently choose record keys. Even the same writer can reuse
// a key in another vault. A revision of one record is not a second action.
const identity = row => JSON.stringify([row.vault, row.writer, row.collection, row.rkey])
const history = Array.from({ length: 51 }, (_, i) => message(i))
const noise = [
  message(51, { ...other, writer: writers[0], rkey: 'msg-0' }),
  message(52, { ...other, writer: writers[1], rkey: 'msg-0' }),
  message(53, { channel: 'elsewhere' }),
  message(54, { collection: 'ink.fieldnotes.page' }),
  message(55, { writer: 'untrusted' }),
]

// Model a bounded read over one complete snapshot. Filter before taking the
// newest window. Older pages must be recoverable even when no event arrived.
function snapshot(records, scope) {
  const generation = Symbol() // local fixture handle, never sent over the wire
  const eligible = records.filter(row => row.vault === scope.vault && row.channel === scope.channel &&
    row.collection === collection && writers.includes(row.writer))
  eligible.sort((a, b) => b.sequence - a.sequence)
  return async offset => {
    const rows = eligible.slice(offset, offset + pageSize)
    return { generation, rows, next: offset + rows.length < eligible.length ? offset + rows.length : null }
  }
}

// A notification is only a hint to repeat the same read. The receipt set
// belongs to the simulated host, so rebuilding the listener cannot erase it.
function listener(read, claims, act) {
  return async function reconcile(signal) {
    let generation
    const pending = []
    let offset = 0
    do {
      signal?.throwIfAborted()
      const page = await read(offset)
      signal?.throwIfAborted()
      if (!offset) generation = page.generation
      if (!generation || generation !== page.generation) throw Error('Snapshot changed')
      const { rows, next } = page
      if (!Array.isArray(rows) || rows.length > pageSize || (offset && !rows.length))
        throw Error('Invalid page')
      if (next !== null && (!rows.length || next !== offset + rows.length)) throw Error('Invalid continuation')
      pending.push(...rows)
      offset = next
    } while (offset !== null)
    for (const row of pending.reverse()) {
      signal?.throwIfAborted()
      const id = identity(row)
      if (claims.has(id)) continue
      claims.add(id)
      await act(id)
    }
  }
}

test('filter before newest 50 and recover the 51st matching message across the page boundary', async () => {
  const read = snapshot([...history, ...noise], target)
  const first = await read(0)
  assert.equal(first.next, 50)
  assert.deepEqual(first.rows, history.slice(1).reverse())
  assert.deepEqual(await read(first.next), { generation: first.generation, rows: [history[0]], next: null })
})

test('two writers using the same key in both vaults produce four independent receipts', async () => {
  const records = [history[0], history[1], noise[0], noise[1]]
  const claims = new Set()
  const actions = []
  for (const scope of [target, other, target, other]) {
    await listener(snapshot(records, scope), claims, id => actions.push(id))()
  }
  assert.equal(new Set(actions).size, 4)
  assert.deepEqual(actions, records.map(identity))
})

test('missed events, concurrent hints, restart and an edited record never repeat an action', async () => {
  const claims = new Set()
  const actions = []
  const act = async id => { actions.push(id) }
  // The listener was disconnected for the entire burst. A reconnect must
  // find the oldest record even if the newest event is delivered first.
  const records = [...noise, ...history]
  const reconcile = listener(snapshot(records, target), claims, act)
  await Promise.all([reconcile(), reconcile()])
  assert.deepEqual(actions, history.map(identity))
  const updated = { ...history[0], sequence: 56 }
  const restarted = listener(snapshot([updated, ...history.slice(1), ...noise], target), claims, act)
  await restarted()
  await reconcile()
  assert.deepEqual(actions, history.map(identity))
})

test('a lost continuation can be retried without committing a partial scan', async () => {
  const claims = new Set()
  const actions = []
  const read = snapshot(history, target)
  const act = id => actions.push(id)
  await assert.rejects(listener(async offset => {
    if (offset) throw Error('Disconnected')
    return read(offset)
  }, claims, act), /Disconnected/)
  assert.equal(claims.size, 0)
  await listener(read, claims, act)()
  assert.deepEqual(actions, history.map(identity))
})

test('an ambiguous action stays claimed while catch-up continues with other records', async () => {
  const claims = new Set()
  const actions = []
  const read = snapshot(history, target)
  const run = listener(read, claims, id => {
    actions.push(id)
    if (actions.length === 1) throw Error('Receipt lost')
  })
  await assert.rejects(run(), /Receipt lost/)
  await run()
  assert.deepEqual(actions, history.map(identity))
})

test('a missed event between reads is recovered without waiting for another event', async () => {
  const actions = []
  const claims = new Set()
  let read = snapshot(history.slice(0, 49), target)
  const reconcile = listener(offset => read(offset), claims, id => actions.push(id))
  await reconcile()
  assert.deepEqual(actions, history.slice(0, 49).map(identity))

  // The next notification is lost. Reopening the channel refreshes the
  // snapshot independently, then a late hint and a new hint arrive together.
  read = snapshot([...history.slice(0, 50), ...noise], target)
  await reconcile()
  assert.deepEqual(actions, history.slice(0, 50).map(identity))
  read = snapshot([...history, ...noise], target)
  await Promise.all([reconcile(), reconcile()])
  assert.deepEqual(actions, history.map(identity))
})

test('a replaced snapshot or broken continuation discards the scan before any action', async () => {
  const read = snapshot(history, target)
  const newer = snapshot([...history, message(56)], target)
  const claims = new Set()
  const actions = []
  const act = id => actions.push(id)
  for (const [broken, reason] of [
    [offset => offset ? newer(offset) : read(offset), /Snapshot changed/],
    [async offset => ({ ...await read(offset), next: 0 }), /Invalid continuation/],
    [async offset => ({ ...await read(offset), rows: history }), /Invalid page/],
    [async offset => offset ? { ...await read(offset), rows: [] } : read(offset), /Invalid page/],
  ]) {
    await assert.rejects(listener(broken, claims, act)(), reason)
    assert.equal(claims.size, 0)
    assert.deepEqual(actions, [])
  }
  await listener(newer, claims, act)()
  assert.deepEqual(actions, [...history, message(56)].map(identity))
})

test('cancellation during a page or between actions resumes only unclaimed identities', async () => {
  const read = snapshot(history, target)
  for (const stopAfter of [0, 1, 50]) {
    const claims = new Set()
    const actions = []
    const controller = new AbortController()
    const run = listener(async offset => {
      const page = await read(offset)
      if (offset && !stopAfter) controller.abort()
      return page
    }, claims, id => {
      actions.push(id)
      if (actions.length === stopAfter) controller.abort()
    })
    await assert.rejects(run(controller.signal), { name: 'AbortError' })
    assert.deepEqual([...claims], history.slice(0, stopAfter).map(identity))
    const restart = listener(read, claims, id => actions.push(id))
    await Promise.all([restart(), restart()])
    assert.deepEqual(actions, history.map(identity))
  }
})

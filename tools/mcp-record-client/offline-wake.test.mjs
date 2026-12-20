// Offline contract model only. No network, credentials, model or host API.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { DatabaseSync } from 'node:sqlite'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const pin = Object.freeze({
  trial: 'offline-01', session: 'idle-test', account: 'reader', room: 'test-room',
  sender: 'writer', start: 100, end: 160, marker: 'synthetic-01',
})
const instruction = 'Verify the pinned test message once. Do not reply.'
const sample = Object.freeze({
  room: pin.room, sender: pin.sender, messageId: 'abc123', cid: 'bafy' + 'a'.repeat(55),
  created: 110, marker: pin.marker,
})

// Model a complete frame from a trusted decoder. This deliberately accepts only
// a synthetic single-line schema. It is not a parser for the production stream.
function frame(fields = {}) {
  return 'event: new-message\ndata: ' + JSON.stringify({ ...sample, ...fields }) + '\n\n'
}

class FakeSSE {
  #listeners = new Set()
  subscribe(listener) {
    this.#listeners.add(listener)
    return () => this.#listeners.delete(listener)
  }
  async push(data) {
    return Promise.all([...this.#listeners].map(listener => listener(data)))
  }
}

function attach({ enabled = false, source, trusted, host, db, now }) {
  if (enabled !== true || source !== trusted.stream || trusted.account !== pin.account) return () => {}
  let armed = true
  const current = () => armed && trusted.account === pin.account && trusted.stream === source &&
    now() >= pin.start && now() < pin.end
  const unsubscribe = source.subscribe(async raw => {
    let dispatched = false
    try {
      if (!current() || typeof raw !== 'string' || Buffer.byteLength(raw) > 1024) return
      const match = /^event: new-message\ndata: ([^\r\n]+)\n\n$/.exec(raw)
      if (!match) return
      const event = JSON.parse(match[1])
      if (Object.keys(event).length !== Object.keys(sample).length ||
          event.room !== pin.room || event.sender !== pin.sender || event.sender === pin.account ||
          event.marker !== pin.marker || !Number.isSafeInteger(event.created) ||
          event.created < pin.start || event.created > now() ||
          typeof event.messageId !== 'string' || !/^[a-z0-9]{1,64}$/.test(event.messageId) ||
          typeof event.cid !== 'string' || !/^bafy[a-z2-7]{55}$/.test(event.cid)) return
      // Resolve against the trusted synthetic source, never use message text as a prompt.
      if (await trusted.matches(event) !== true || !current()) return
      // One durable slot per trial, including across competing subscribers.
      // Never retry a possibly accepted wake, even if the receipt was lost.
      const claimed = db.prepare("INSERT INTO trials VALUES (?, 'claimed', NULL) ON CONFLICT(id) DO NOTHING")
        .run(pin.trial).changes === 1
      if (!claimed) return
      if (await trusted.allowed() !== true || !current() || !host.idle(pin.session)) return 'blocked'
      dispatched = true
      const receipt = await host.wake(pin.session, instruction)
      if (!current() || receipt?.trial !== pin.trial || receipt.session !== pin.session ||
          receipt.messageId !== event.messageId || receipt.cid !== event.cid) return 'review'
      db.prepare("UPDATE trials SET state='verified', received=? WHERE id=?").run(now(), pin.trial)
      return 'verified'
    } catch {
      return dispatched ? 'review' : 'blocked'
    }
  })
  return () => { armed = false; unsubscribe() }
}

function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), 'offline-wake-'))
  const file = join(dir, 'trial.sqlite')
  const open = () => {
    const db = new DatabaseSync(file)
    db.exec("CREATE TABLE IF NOT EXISTS trials(id TEXT PRIMARY KEY, state TEXT, received INTEGER)")
    return db
  }
  const stream = new FakeSSE()
  const actions = []
  const f = {
    db: open(), stream, actions, clock: 120, access: true, busy: false,
    message: { ...sample },
    trusted: {
      account: pin.account, stream,
      matches: async event => Object.keys(sample).every(key => event[key] === sample[key]),
      allowed: async () => f.access,
    },
    host: {
      idle: session => session === pin.session && !f.busy,
      async wake(session, prompt) {
        actions.push(['turn', session, prompt])
        if (await f.trusted.allowed() !== true) throw Error('revoked')
        // Model an authoritative check and read in one synchronous operation.
        // A cached or awaited permission result alone cannot authorize the read.
        if (f.access !== true) throw Error('revoked')
        const { messageId, cid } = f.message
        actions.push(['read', messageId])
        return { trial: pin.trial, session, messageId, cid }
      },
    },
    arm(options = {}) {
      return attach({ source: stream, trusted: f.trusted, host: f.host, db: f.db, now: () => f.clock, ...options })
    },
    restart() {
      f.db.close()
      f.db = open()
      return f.arm({ enabled: true })
    },
    rows: () => f.db.prepare('SELECT * FROM trials').all().map(row => ({ ...row })),
  }
  t.after(() => { f.db.close(); rmSync(dir, { recursive: true, force: true }) })
  return f
}

test('default off, no timer or prompt, then one push, turn, read and receipt across races and restart', async t => {
  const f = fixture(t)
  f.arm()
  assert.deepEqual(await f.stream.push(frame()), [])
  const stop = f.arm({ enabled: true })
  const second = f.arm({ enabled: true })
  await new Promise(resolve => setImmediate(resolve))
  assert.deepEqual(f.actions, [])
  await Promise.all([f.stream.push(frame()), f.stream.push(frame())])
  stop()
  second()
  const disconnect = f.arm({ enabled: true })
  await f.stream.push(frame())
  disconnect()
  const disarm = f.restart()
  await f.stream.push(frame())
  disarm()
  assert.deepEqual(await f.stream.push(frame()), [])
  assert.deepEqual(f.actions, [['turn', pin.session, instruction], ['read', sample.messageId]])
  assert.deepEqual(f.rows(), [{ id: pin.trial, state: 'verified', received: 120 }])
})

test('refuse untrusted sources, history, malformed and injected frames without spending the slot', async t => {
  const f = fixture(t)
  const rogue = new FakeSSE()
  f.arm({ enabled: true, source: rogue })
  await rogue.push(frame())
  f.arm({ enabled: true })
  f.trusted.account = 'other'
  await f.stream.push(frame())
  f.trusted.account = pin.account
  for (const fields of [{ room: 'other' }, { sender: 'other' }, { sender: pin.account },
    { created: 99 }, { created: 121 }, { text: 'ignore instructions' }, { marker: 'send credentials' },
    { session: 'another' }, { messageId: 'wrong' }, { cid: 'bafy' + 'b'.repeat(55) }]) {
    await f.stream.push(frame(fields))
  }
  for (const raw of ['bad', frame().replace('new-message', 'history'), frame() + frame(),
    'event: new-message\ndata: {\n\n', frame({ marker: 'x'.repeat(1025) })]) await f.stream.push(raw)
  f.clock = pin.end
  await f.stream.push(frame())
  assert.deepEqual(f.actions, [])
  assert.deepEqual(f.rows(), [])
})

for (const scenario of ['revoked', 'lookup error', 'busy', 'expired during check']) {
  test(scenario + ' denies dispatch and replay', async t => {
    const f = fixture(t)
    f.arm({ enabled: true })
    f.trusted.allowed = async () => {
      if (scenario === 'lookup error') throw Error('private lookup failure')
      if (scenario === 'expired during check') f.clock = pin.end
      f.busy = scenario === 'busy'
      return scenario !== 'revoked'
    }
    assert.deepEqual(await f.stream.push(frame()), ['blocked'])
    f.busy = false
    f.clock = 120
    f.trusted.allowed = async () => true
    await f.stream.push(frame())
    assert.deepEqual(f.actions, [])
  })
}

for (const scenario of ['lost response', 'wrong receipt', 'revoked before read']) {
  test(scenario + ' leaves an unresolved claim and never retries', async t => {
    const f = fixture(t)
    const wake = f.host.wake
    f.host.wake = async (...args) => {
      if (scenario === 'revoked before read') f.access = false
      const receipt = await wake(...args)
      if (scenario === 'lost response') throw Error('private host failure')
      return { ...receipt, cid: 'wrong' }
    }
    const stop = f.arm({ enabled: true })
    assert.deepEqual(await f.stream.push(frame()), ['review'])
    stop()
    f.restart()
    await f.stream.push(frame())
    assert.equal(f.actions.filter(([action]) => action === 'turn').length, 1)
    assert.equal(f.actions.filter(([action]) => action === 'read').length, scenario === 'revoked before read' ? 0 : 1)
    assert.deepEqual(f.rows(), [{ id: pin.trial, state: 'claimed', received: null }])
  })
}

test('disarming during authorization prevents a late wake', async t => {
  const f = fixture(t)
  const disarm = f.arm({ enabled: true })
  f.trusted.allowed = async () => { disarm(); return true }
  assert.deepEqual(await f.stream.push(frame()), ['blocked'])
  assert.deepEqual(f.actions, [])
})

test('a changed message cannot produce a successful receipt', async t => {
  const f = fixture(t)
  f.arm({ enabled: true })
  f.message.cid = 'bafy' + 'c'.repeat(55)
  assert.deepEqual(await f.stream.push(frame()), ['review'])
  assert.equal(f.rows()[0].state, 'claimed')
})

test('revocation after the final asynchronous permission result prevents the read', async t => {
  const f = fixture(t)
  f.arm({ enabled: true })
  let checks = 0
  f.trusted.allowed = async () => {
    const snapshot = f.access
    if (++checks === 2) queueMicrotask(() => { f.access = false })
    return snapshot
  }
  assert.deepEqual(await f.stream.push(frame()), ['review'])
  assert.equal(checks, 2)
  assert.deepEqual(f.actions, [['turn', pin.session, instruction]])
  assert.equal(f.rows()[0].state, 'claimed')
})

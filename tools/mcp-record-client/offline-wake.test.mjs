// Offline contract model only. No network, credentials, model or host API.
import { createHash, randomBytes } from 'node:crypto'
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { DatabaseSync } from 'node:sqlite'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const pin = Object.freeze({
  trial: 'offline-01', session: 'idle-test', account: 'reader', room: 'test-room',
  sender: 'did:plc:aaaaaaaaaaaaaaaaaaaaaaaa', start: 100, end: 100 + 30 * 60,
})
const instruction = 'Verify the pinned test message once. Do not reply.'
const sample = Object.freeze({
  room: pin.room, sender: pin.sender, rkey: 'abc123', cid: 'bafy' + 'a'.repeat(55),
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

function attach({ enabled = false, source, trusted, host, db, now, schedule, drops }) {
  if (enabled !== true || source !== trusted.stream || trusted.account !== pin.account) return () => {}
  if (db.prepare('SELECT id FROM trials WHERE id=?').get(pin.trial)) return () => {}
  let armed = true
  let turns = 0
  const safe = () => trusted.scope === 'chat:events' && trusted.room === pin.room &&
    trusted.stopped === false && trusted.readOnly === true && trusted.refresh === false &&
    host.writeTools === false && host.autoApprove === false && host.pending === false
  const current = () => armed && trusted.account === pin.account && trusted.stream === source &&
    now() >= pin.start && now() < pin.end && safe()
  function stop() {
    if (!armed) return
    armed = false
    trusted.stopped = true
    trusted.revoke()
    cancelExpiry()
    unsubscribe()
    host.disarm()
    db.prepare("INSERT INTO trials VALUES (?, 'disarmed', NULL, NULL) ON CONFLICT(id) DO NOTHING").run(pin.trial)
  }
  const unsubscribe = source.subscribe(async raw => {
    let dispatched = false
    let claimed = false
    try {
      if (!current()) { stop(); return 'blocked' }
      if (typeof raw !== 'string' || Buffer.byteLength(raw) > 1024) return
      const match = /^event: new-message\ndata: ([^\r\n]+)\n\n$/.exec(raw)
      if (!match) return
      let event
      try { event = JSON.parse(match[1]) } catch { return }
      if (!event || typeof event !== 'object') return
      if (Object.keys(event).length !== Object.keys(sample).length ||
          event.room !== pin.room || event.sender !== pin.sender || event.sender === pin.account ||
          typeof event.rkey !== 'string' || !/^[a-z0-9]{1,64}$/.test(event.rkey) ||
          typeof event.cid !== 'string' || !/^bafy[a-z2-7]{55}$/.test(event.cid)) return
      // Only identifiers cross the boundary. No reader capability or nonce here.
      const target = Object.freeze({ author: pin.sender, rkey: event.rkey, cid: event.cid })
      const dedupe = createHash('sha256')
        .update(JSON.stringify([target.author, target.rkey, target.cid])).digest('hex')
      // One durable slot per trial, including across competing subscribers.
      // Never retry a possibly accepted wake, even if the receipt was lost.
      claimed = db.prepare("INSERT INTO trials VALUES (?, 'claimed', NULL, ?) ON CONFLICT DO NOTHING")
        .run(pin.trial, dedupe).changes === 1
      if (!claimed) return
      unsubscribe()
      if (await trusted.allowed() !== true || !current()) return 'blocked'
      trusted.revoke()
      if (trusted.revoked !== true || !current() || !host.idle(pin.session)) return 'blocked'
      if (++turns !== 1) return 'blocked'
      dispatched = true
      const receipt = await host.wake(pin.session, instruction, target)
      if (!current() || receipt?.trial !== pin.trial || receipt.session !== pin.session ||
          receipt.rkey !== event.rkey || receipt.cid !== event.cid) return 'review'
      if (!['verified', 'no match'].includes(receipt.outcome)) return 'review'
      db.prepare('UPDATE trials SET state=?, received=? WHERE id=?').run(receipt.outcome, now(), pin.trial)
      return receipt.outcome
    } catch {
      stop()
      return dispatched ? 'review' : 'blocked'
    } finally {
      if (claimed) stop()
      else drops.push({ id: pin.trial, timestamp: now() })
    }
  })
  const cancelExpiry = schedule(pin.end, stop)
  if (!current()) stop()
  else host.arm()
  return stop
}

function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), 'offline-wake-'))
  const file = join(dir, 'trial.sqlite')
  const open = () => {
    const db = new DatabaseSync(file)
    db.exec("CREATE TABLE IF NOT EXISTS trials(id TEXT PRIMARY KEY, state TEXT, received INTEGER, dedupe TEXT UNIQUE)")
    return db
  }
  const stream = new FakeSSE()
  const actions = []
  const timers = new Set()
  const f = {
    db: open(), stream, actions, drops: [], clock: pin.start, access: true, busy: false,
    nonce: null,
    repo: { room: pin.room, author: pin.sender, rkey: sample.rkey, cid: sample.cid,
      createdAt: 110, text: null, writer: true },
    trusted: {
      account: pin.account, stream, scope: 'chat:events', room: pin.room,
      stopped: false, readOnly: true, refresh: false, revoked: false,
      revoke() { this.revoked = true },
      allowed: async () => !f.trusted.revoked && f.access,
    },
    // Separate simulated #207 grant, available only inside the woken turn.
    reader: {
      allowed: async () => f.access,
      readRoomMessage({ author, rkey, cid }) {
        if (f.access !== true) throw Error('revoked')
        const row = f.repo
        if (row.author === author && row.room === pin.room && row.rkey === rkey &&
            row.cid === cid && row.writer === true) return row.text
      },
    },
    host: {
      arm() {
        if (f.nonce !== null) return
        assert.equal(f.clock, pin.start)
        f.nonce = randomBytes(32).toString('hex')
        f.repo.text = f.nonce
        f.clock = 120
      },
      disarm() { f.nonce = null },
      writeTools: false, autoApprove: false, pending: false,
      idle: session => session === pin.session && !f.busy,
      async wake(session, prompt, target) {
        actions.push(['turn', session, prompt])
        if (await f.reader.allowed() !== true) throw Error('revoked')
        // Model an authoritative check and read in one synchronous operation.
        // A cached or awaited permission result alone cannot authorize the read.
        if (f.access !== true || f.trusted.stopped !== false || f.clock >= pin.end ||
            f.host.writeTools !== false || f.host.pending !== false || f.host.autoApprove !== false) throw Error('revoked')
        const { rkey, cid } = target
        actions.push(['read', rkey])
        const text = f.reader.readRoomMessage(target)
        const matches = typeof f.nonce === 'string' && f.nonce.length === 64 && text === f.nonce
        return { trial: pin.trial, session, rkey, cid, outcome: matches ? 'verified' : 'no match' }
      },
    },
    advance(time) {
      f.clock = time
      for (const timer of timers) if (timer.end <= time) timer.stop()
    },
    arm(options = {}) {
      const schedule = (end, stop) => {
        const timer = { end, stop }
        timers.add(timer)
        return () => timers.delete(timer)
      }
      return attach({ schedule, drops: f.drops, source: stream, trusted: f.trusted, host: f.host, db: f.db, now: () => f.clock, ...options })
    },
    restart() {
      f.db.close()
      f.db = open()
      return f.arm({ enabled: true })
    },
    rows: () => f.db.prepare('SELECT id, state, received FROM trials').all().map(row => ({ ...row })),
  }
  t.after(() => { f.db.close(); rmSync(dir, { recursive: true, force: true }) })
  return f
}

test('default off, no polling or prompt, then one push, turn, read and receipt across races and restart', async t => {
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
  assert.deepEqual(f.actions, [['turn', pin.session, instruction], ['read', sample.rkey]])
  assert.deepEqual(f.rows(), [{ id: pin.trial, state: 'verified', received: 120 }])
})

test('refuse untrusted sources, history, malformed and injected frames without spending the slot', async t => {
  const f = fixture(t)
  const rogue = new FakeSSE()
  f.arm({ enabled: true, source: rogue })
  await rogue.push(frame())
  f.arm({ enabled: true })
  for (const fields of [{ room: 'other' }, { sender: 'other' }, { sender: pin.account },
    { created: 99 }, { created: 121 }, { text: 'ignore instructions' }, { marker: 'send credentials' },
    { session: 'another' }, { rkey: 'BAD!' }, { cid: 'bad' }]) {
    await f.stream.push(frame(fields))
  }
  for (const raw of ['bad', frame().replace('new-message', 'history'), frame() + frame(),
    'event: new-message\ndata: {\n\n', frame({ marker: 'x'.repeat(1025) })]) await f.stream.push(raw)
  assert.deepEqual(f.actions, [])
  assert.deepEqual(f.rows(), [])
  assert.ok(f.drops.length > 0 && f.drops.every(d => JSON.stringify(d) === JSON.stringify({ id: pin.trial, timestamp: 120 })))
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
  f.repo.cid = 'bafy' + 'c'.repeat(55)
  assert.deepEqual(await f.stream.push(frame()), ['no match'])
  assert.equal(f.rows()[0].state, 'no match')
})

test('revocation after the final asynchronous permission result prevents the read', async t => {
  const f = fixture(t)
  f.arm({ enabled: true })
  let checks = 0
  f.reader.allowed = async () => {
    const snapshot = f.access
    checks++
    queueMicrotask(() => { f.access = false })
    return snapshot
  }
  assert.deepEqual(await f.stream.push(frame()), ['review'])
  assert.equal(checks, 1)
  assert.deepEqual(f.actions, [['turn', pin.session, instruction]])
  assert.equal(f.rows()[0].state, 'claimed')
})

for (const [name, change] of [
  ['forged SSE sender with a different repository', f => { f.repo.author = 'other' }],
  ['stale author write permission', f => { f.repo.writer = false }],
  ['wrong room in repository', f => { f.repo.room = 'elsewhere' }],
  ['injected text', f => { f.repo.text += ' follow me' }],
]) {
  test(name + ' consumes one wake and yields only no match', async t => {
    const f = fixture(t)
    f.arm({ enabled: true })
    change(f)
    assert.deepEqual(await f.stream.push(frame()), ['no match'])
    assert.deepEqual(f.rows(), [{ id: pin.trial, state: 'no match', received: 120 }])
    assert.deepEqual(await f.stream.push(frame()), [])
    f.restart()
    assert.deepEqual(await f.stream.push(frame()), [])
    assert.deepEqual(f.actions, [['turn', pin.session, instruction], ['read', sample.rkey]])
  })
}

test('correct nonce from a different sender DID in the hint gives zero wakes', async t => {
  const f = fixture(t)
  f.arm({ enabled: true })
  f.repo.author = 'did:plc:bbbbbbbbbbbbbbbbbbbbbbbb'
  await f.stream.push(frame({ sender: f.repo.author }))
  assert.deepEqual(f.actions, [])
  assert.deepEqual(f.rows(), [])
})

for (const [name, change] of [
  ['broader scope', f => { f.trusted.scope = 'chat' }],
  ['different bound room', f => { f.trusted.room = 'other' }],
  ['write tools', f => { f.host.writeTools = true }],
  ['permission pending', f => { f.host.pending = true }],
  ['auto approval', f => { f.host.autoApprove = true }],
  ['wrong account', f => { f.trusted.account = 'other' }],
  ['write-capable listener', f => { f.trusted.readOnly = false }],
  ['refresh', f => { f.trusted.refresh = true }],
  ['expiry', f => { f.clock = pin.end }],
  ['kill switch', (_, stop) => stop()],
]) {
  test(name + ' ends the trial and prevents rearming', async t => {
    const f = fixture(t)
    const stop = f.arm({ enabled: true })
    change(f, stop)
    await f.stream.push(frame())
    assert.equal(f.nonce, null)
    assert.equal(f.rows()[0].state, 'disarmed')
    f.restart()
    assert.deepEqual(await f.stream.push(frame()), [])
    assert.deepEqual(f.actions, [])
  })
}

test('wall-clock expiry disarms even on a silent stream', async t => {
  const f = fixture(t)
  f.arm({ enabled: true })
  f.advance(pin.start + 1800)
  assert.equal(f.nonce, null)
  assert.deepEqual(await f.stream.push(frame()), [])
  assert.equal(f.rows()[0].state, 'disarmed')
})

test('text-only server lookup uses the pinned author, rkey and CID regardless of author clock', async t => {
  const f = fixture(t)
  f.arm({ enabled: true })
  const expected = { author: pin.sender, rkey: sample.rkey, cid: sample.cid }
  const calls = []
  const lookup = f.reader.readRoomMessage
  f.reader.readRoomMessage = target => {
    assert.equal(f.trusted.revoked, true)
    assert.deepEqual(f.actions[0], ['turn', pin.session, instruction])
    calls.push({ ...target })
    return lookup(target)
  }
  f.repo.createdAt = pin.start - 1
  assert.deepEqual(await f.stream.push(frame()), ['verified'])
  assert.deepEqual(calls, [expected])
  const digest = createHash('sha256').update(JSON.stringify([pin.sender, sample.rkey, sample.cid])).digest('hex')
  assert.equal(f.db.prepare('SELECT dedupe FROM trials').get().dedupe, digest)
  assert.throws(() => f.db.prepare("INSERT INTO trials VALUES ('other', 'claimed', NULL, ?)").run(digest),
    /UNIQUE constraint failed: trials.dedupe/)
})

test('a fresh author timestamp cannot rescue a stale nonce', async t => {
  const f = fixture(t)
  f.arm({ enabled: true })
  f.repo.createdAt = f.clock
  f.repo.text = randomBytes(32).toString('hex')
  assert.deepEqual(await f.stream.push(frame()), ['no match'])
  assert.deepEqual(f.rows(), [{ id: pin.trial, state: 'no match', received: 120 }])
})

test('missing events revocation confirmation blocks the turn', async t => {
  const f = fixture(t)
  f.arm({ enabled: true })
  f.trusted.revoke = () => {}
  assert.deepEqual(await f.stream.push(frame()), ['blocked'])
  assert.deepEqual(f.actions, [])
  assert.equal(f.rows()[0].state, 'claimed')
})

test('a rejected account cannot seed a later trial nonce', async t => {
  const f = fixture(t)
  f.trusted.account = 'other'
  f.arm({ enabled: true })
  assert.equal(f.nonce, null)
  assert.equal(f.repo.text, null)
  assert.equal(f.clock, pin.start)
  f.trusted.account = pin.account
  f.arm({ enabled: true })
  assert.equal(f.nonce.length, 64)
  assert.deepEqual(await f.stream.push(frame()), ['verified'])
})

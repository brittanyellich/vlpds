import assert from 'node:assert/strict'
import { test } from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import {
  checkLink, confirmLink, declaration, endorse, endorsementWrite, listEndorsements, lookUp, parseTarget, removeEndorsement, type Call,
} from '../src/lib/endorsements.ts'
import { CandidateList, EndorsementList, UNCONFIRMED_HANDLE } from '../src/pages/account/EndorsementList.ts'

const ME = 'did:plc:testprincipalaaaaaaaaaaa'
const AGENT = 'did:plc:testagentbbbbbbbbbbbbbbb'
const OTHER = 'did:plc:testagentccccccccccccccc'
const GONE = 'did:plc:testagentddddddddddddddd'
// Hosted on another PDS: vlpds resolveDid would not answer for it.
const REMOTE = 'did:plc:testremoteeeeeeeeeeeeeee'

/** A fake PDS: DID documents, handles and the principal's endorsement records. Logs every call. */
function fakePds() {
  const docs: Record<string, any> = {
    [ME]: { id: ME, alsoKnownAs: ['at://me.test'] },
    [AGENT]: { id: AGENT, alsoKnownAs: ['at://agent.test', declaration(ME)] },
    [OTHER]: { id: OTHER, alsoKnownAs: ['at://other.test'] },
    [REMOTE]: { id: REMOTE, alsoKnownAs: ['at://bot.elsewhere.example', declaration(ME)] },
  }
  const handles: Record<string, string> = { 'agent.test': AGENT, 'other.test': OTHER, 'me.test': ME, 'liar.test': AGENT, 'bot.elsewhere.example': REMOTE }
  const records = new Map<string, unknown>()
  const failing = new Set<string>()
  const lying: Record<string, unknown> = {}
  const cached: Record<string, any> = {}
  const refreshFailing = new Set<string>()
  const refreshed: string[] = []
  const log: string[] = []
  const flight = { now: 0, max: 0 }
  const net = { down: false, listDown: false, readDown: false, refuseWrites: false, loseWrites: false }
  const call = (async (method: string, { params, body }: { params?: Record<string, string>; body?: any }) => {
    log.push(method)
    flight.max = Math.max(flight.max, ++flight.now)
    await new Promise(r => setImmediate(r))
    flight.now--
    switch (method) {
      case 'com.atproto.identity.resolveHandle':
        if (!handles[params!.handle]) throw new Error('Unable to resolve handle')
        return { did: handles[params!.handle] }
      case 'com.atproto.identity.resolveIdentity':
      case 'com.atproto.identity.refreshIdentity': {
        // Like vlpds identity_info: any DID, local or remote; "handle.invalid" unless the
        // document's first at:// handle resolves back to the DID. resolveIdentity may
        // answer from the cache; refreshIdentity (a POST) re-resolves and replaces it.
        const refresh = method === 'com.atproto.identity.refreshIdentity'
        if (refresh) {
          assert.equal(params, undefined)
          assert.deepEqual(Object.keys(body), ['identifier'])
          refreshed.push(body.identifier)
        }
        const did = refresh ? body.identifier : params!.identifier
        if (failing.has(did) || (refresh && refreshFailing.has(did))) throw new Error('Could not resolve DID')
        if (lying[did]) return lying[did]
        if (refresh) delete cached[did]
        // An unreachable directory: vlpds answers with its own document, which has no declaration.
        const doc = net.down ? { id: did, alsoKnownAs: docs[did].alsoKnownAs.slice(0, 1) } : cached[did] ?? docs[did]
        if (!doc) throw new Error('DID not found')
        const claimed = (doc.alsoKnownAs ?? []).find((a: string) => a.startsWith('at://'))?.slice(5)
        return { did, handle: claimed && handles[claimed] === did ? claimed : 'handle.invalid', didDoc: doc }
      }
      case 'vlpds.agent.listAgents':
        if (net.listDown) throw new Error('unavailable')
        // Two-way, like the server: a declaration it can read and an exact record.
        return { agents: net.down ? [] : [...records.keys()].filter(did => docs[did]?.alsoKnownAs.includes(declaration(ME))).map(did => ({ did })) }
      case 'com.atproto.repo.getRecord':
        if (net.readDown) throw new Error('unavailable')
        if (!records.has(params!.rkey)) throw Object.assign(new Error('Could not locate record'), { error: 'RecordNotFound' })
        return { value: records.get(params!.rkey) }
      case 'com.atproto.repo.createRecord':
        assert.equal(body.repo, ME)
        if (net.refuseWrites) throw new Error('refused')
        if (records.has(body.rkey)) throw new Error('Record already exists')
        records.set(body.rkey, body.record)
        if (net.loseWrites) throw new Error('connection reset')
        return { uri: `at://${ME}/${body.collection}/${body.rkey}`, cid: 'bafy' }
      case 'com.atproto.repo.deleteRecord':
        assert.equal(body.repo, ME)
        records.delete(body.rkey)
        return {}
      case 'com.atproto.repo.listRecords': {
        const all = [...records].map(([rkey, value]) => ({ uri: `at://${ME}/link.ident.endorsement/${rkey}`, value }))
        const start = Number(params!.cursor ?? 0)
        const page = all.slice(start, start + 2)
        return { records: page, cursor: start + 2 < all.length ? String(start + 2) : undefined }
      }
    }
    throw new Error(`unexpected ${method}`)
  }) as Call
  return { call, docs, handles, records, log, flight, failing, lying, cached, refreshFailing, refreshed, net }
}

test('parseTarget accepts a handle or a did:plc and nothing else', () => {
  assert.deepEqual(parseTarget(' @Agent.Test '), { handle: 'agent.test' })
  assert.deepEqual(parseTarget(AGENT), { did: AGENT })
  assert.ok('error' in parseTarget('did:web:example.com'))
  assert.ok('error' in parseTarget('did:plc:short'))
  assert.ok('error' in parseTarget('not a handle'))
  assert.ok('error' in parseTarget(''))
})

test('the write is exactly the record verify_pair accepts, keyed by the agent DID', () => {
  assert.deepEqual(endorsementWrite(ME, AGENT), {
    repo: ME, collection: 'link.ident.endorsement', rkey: AGENT,
    record: { $type: 'link.ident.endorsement', agent: AGENT }, validate: false,
  })
  assert.throws(() => endorsementWrite(ME, 'agent.test'))
  assert.throws(() => endorsementWrite(ME, ME))
})

test('lookUp resolves fresh and reports whether the agent declares this principal', async () => {
  const pds = fakePds()
  assert.deepEqual(await lookUp(pds.call, ME, 'agent.test'), { did: AGENT, handle: 'agent.test', declares: true })
  assert.deepEqual(await lookUp(pds.call, ME, AGENT), { did: AGENT, handle: 'agent.test', declares: true })
  assert.deepEqual(await lookUp(pds.call, ME, 'other.test'), { did: OTHER, handle: 'other.test', declares: false })
  // A handle that resolves to a DID whose document names another handle is not shown as that handle.
  assert.deepEqual(await lookUp(pds.call, ME, 'liar.test'), { did: AGENT, handle: undefined, declares: true })
  // A DID document naming a handle that resolves to someone else shows no handle.
  pds.docs[OTHER].alsoKnownAs = ['at://agent.test']
  assert.deepEqual(await lookUp(pds.call, ME, OTHER), { did: OTHER, handle: undefined, declares: false })
  await assert.rejects(lookUp(pds.call, ME, 'me.test'), /your own account/)
  pds.docs[AGENT] = { id: OTHER, alsoKnownAs: [declaration(ME)] }
  await assert.rejects(lookUp(pds.call, ME, AGENT), /did not match/)
})

test('endorse needs the exact DID confirmed and a declaration that is still current', async () => {
  const pds = fakePds()
  await assert.rejects(endorse(pds.call, ME, AGENT, OTHER), /Confirm/)
  assert.deepEqual(pds.log, [])

  pds.docs[AGENT].alsoKnownAs = ['at://agent.test']
  await assert.rejects(endorse(pds.call, ME, AGENT, AGENT), /no longer declares/)
  assert.ok(!pds.log.includes('com.atproto.repo.createRecord'))

  pds.docs[AGENT].alsoKnownAs = ['at://agent.test', declaration(ME)]
  await endorse(pds.call, ME, AGENT, AGENT)
  assert.deepEqual(pds.records.get(AGENT), { $type: 'link.ident.endorsement', agent: AGENT })
  assert.equal(pds.log.filter(m => m === 'com.atproto.repo.createRecord').length, 1)
  // A second endorse never overwrites the existing record.
  await assert.rejects(endorse(pds.call, ME, AGENT, AGENT), /already exists/)
})

test('listEndorsements pages through every record and checks each one fresh, including stale ones', async () => {
  const pds = fakePds()
  pds.records.set(AGENT, { $type: 'link.ident.endorsement', agent: AGENT })
  pds.records.set(OTHER, { $type: 'link.ident.endorsement', agent: OTHER })
  pds.records.set(GONE, { $type: 'link.ident.endorsement', agent: GONE })
  pds.records.set('self', { $type: 'link.ident.endorsement', agent: AGENT })
  pds.records.set(`${AGENT}x`, { $type: 'link.ident.endorsement', agent: AGENT, note: 'extra' })
  const { entries, more } = await listEndorsements(pds.call, ME)
  assert.equal(more, false)
  assert.deepEqual(entries.map(e => [e.rkey, e.status]), [
    [AGENT, 'paired'], [OTHER, 'stale'], [GONE, 'unavailable'], ['self', 'malformed'], [`${AGENT}x`, 'malformed'],
  ])
  assert.equal(pds.log.filter(m => m === 'com.atproto.repo.listRecords').length, 3)

  // Hitting the page limit is reported, never a silently short list.
  const capped = await listEndorsements(pds.call, ME, 1)
  assert.equal(capped.entries.length, 2)
  assert.equal(capped.more, true)
})

test('identity checks for a long list run at most four at a time', async () => {
  const pds = fakePds()
  const dids = Array.from({ length: 12 }, (_, i) => `did:plc:testmany${'abcdefghijkl'[i]}aaaaaaaaaaaaaaa`)
  for (const did of dids) {
    pds.docs[did] = { id: did, alsoKnownAs: [declaration(ME)] }
    pds.records.set(did, { $type: 'link.ident.endorsement', agent: did })
  }
  const { entries } = await listEndorsements(pds.call, ME)
  assert.deepEqual(entries.map(e => [e.rkey, e.status]), dids.map(d => [d, 'paired']))
  assert.ok(pds.flight.max <= 4, `at most 4 calls at once, saw ${pds.flight.max}`)
})

test('agents on another PDS are looked up, endorsed and listed like local ones', async () => {
  const pds = fakePds()
  assert.deepEqual(await lookUp(pds.call, ME, '@bot.elsewhere.example'), { did: REMOTE, handle: 'bot.elsewhere.example', declares: true })
  assert.deepEqual(await lookUp(pds.call, ME, REMOTE), { did: REMOTE, handle: 'bot.elsewhere.example', declares: true })
  await endorse(pds.call, ME, REMOTE, REMOTE)
  await endorse(pds.call, ME, AGENT, AGENT)
  assert.deepEqual(pds.records.get(REMOTE), { $type: 'link.ident.endorsement', agent: REMOTE })
  const { entries } = await listEndorsements(pds.call, ME)
  assert.deepEqual(entries.map(e => [e.rkey, e.handle, e.status]), [
    [REMOTE, 'bot.elsewhere.example', 'paired'], [AGENT, 'agent.test', 'paired'],
  ])
  // resolveDid only answers for local accounts; refreshIdentity is only used for the
  // pre-write recheck of the confirmed agent DID, never the principal's own.
  assert.ok(!pds.log.includes('com.atproto.identity.resolveDid'))
  assert.deepEqual(pds.refreshed, [REMOTE, AGENT])
})

test('a remote agent that declares you can be endorsed from the candidate row', async () => {
  const pds = fakePds()
  const found = await lookUp(pds.call, ME, REMOTE)
  const html = renderToStaticMarkup(createElement(CandidateList, { candidates: [found], onEndorse: () => {} }))
  assert.match(html, /@bot\.elsewhere\.example/)
  assert.match(html, /<button[^>]*>Endorse…<\/button>/)
  assert.ok(!/disabled/.test(html))
  const res = await endorse(pds.call, ME, REMOTE, REMOTE)
  assert.equal(res.uri, `at://${ME}/link.ident.endorsement/${REMOTE}`)
  assert.deepEqual(pds.records.get(REMOTE), { $type: 'link.ident.endorsement', agent: REMOTE })
})

test('a remote agent whose handle does not match is shown without one, as not confirmed', async () => {
  const pds = fakePds()
  // The document names a handle that points somewhere else.
  pds.handles['bot.elsewhere.example'] = OTHER
  const byDid = await lookUp(pds.call, ME, REMOTE)
  assert.deepEqual(byDid, { did: REMOTE, handle: undefined, declares: true })
  const html = renderToStaticMarkup(createElement(CandidateList, { candidates: [byDid], onEndorse: () => {} }))
  assert.ok(!html.includes('@'))
  assert.ok(html.includes(REMOTE))
  // A literal handle.invalid answer is never shown either.
  pds.lying[REMOTE] = { did: REMOTE, handle: 'handle.invalid', didDoc: { id: REMOTE, alsoKnownAs: ['at://handle.invalid', declaration(ME)] } }
  assert.equal((await lookUp(pds.call, ME, REMOTE)).handle, undefined)
  assert.equal(UNCONFIRMED_HANDLE, 'Not confirmed by the agent’s DID document')
})

test('the pre-write recheck bypasses the identity cache and fails closed', async () => {
  const pds = fakePds()
  // The cache still has the declaration; the agent has since withdrawn it.
  pds.cached[REMOTE] = { id: REMOTE, alsoKnownAs: ['at://bot.elsewhere.example', declaration(ME)] }
  pds.docs[REMOTE].alsoKnownAs = ['at://bot.elsewhere.example']
  assert.equal((await lookUp(pds.call, ME, REMOTE)).declares, true)
  await assert.rejects(endorse(pds.call, ME, REMOTE, REMOTE), /no longer declares/)
  assert.ok(!pds.log.includes('com.atproto.repo.createRecord'))

  // Refresh unavailable: no fallback to the cached answer.
  const p2 = fakePds()
  p2.refreshFailing.add(REMOTE)
  assert.equal((await lookUp(p2.call, ME, REMOTE)).declares, true)
  await assert.rejects(endorse(p2.call, ME, REMOTE, REMOTE), /Could not resolve.*Nothing was written/)
  // Refresh answers for a different identity.
  p2.refreshFailing.delete(REMOTE)
  p2.lying[REMOTE] = { did: OTHER, handle: 'other.test', didDoc: p2.docs[OTHER] }
  await assert.rejects(endorse(p2.call, ME, REMOTE, REMOTE), /did not match.*Nothing was written/)
  p2.refreshFailing.delete(REMOTE)
  p2.lying[REMOTE] = { did: REMOTE, handle: 'bot.elsewhere.example', didDoc: { ...p2.docs[REMOTE], id: OTHER } }
  await assert.rejects(endorse(p2.call, ME, REMOTE, REMOTE), /did not match/)
  assert.ok(!p2.log.includes('com.atproto.repo.createRecord'))
  // The refresh comes after confirmation and right before the write, for the agent only.
  delete p2.lying[REMOTE]
  p2.log.length = 0
  await endorse(p2.call, ME, REMOTE, REMOTE)
  const writes = p2.log.filter(m => m !== 'com.atproto.identity.resolveHandle')
  assert.deepEqual(writes, ['com.atproto.identity.refreshIdentity', 'com.atproto.repo.createRecord'])
  assert.ok(!p2.refreshed.includes(ME))
})

test('looking up and listing never refresh; each endorse refreshes exactly once', async () => {
  const pds = fakePds()
  await lookUp(pds.call, ME, REMOTE)
  await lookUp(pds.call, ME, '@agent.test')
  assert.deepEqual(pds.refreshed, [])
  await endorse(pds.call, ME, REMOTE, REMOTE)
  assert.deepEqual(pds.refreshed, [REMOTE])
  await endorse(pds.call, ME, AGENT, AGENT)
  assert.deepEqual(pds.refreshed, [REMOTE, AGENT])
  pds.records.set(OTHER, { $type: 'link.ident.endorsement', agent: OTHER })
  pds.records.set('bad', { nope: true })
  await listEndorsements(pds.call, ME)
  assert.deepEqual(pds.refreshed, [REMOTE, AGENT])
})

test('a remote agent whose declaration is missing or changed cannot be endorsed and lists as stale', async () => {
  const pds = fakePds()
  pds.docs[REMOTE].alsoKnownAs = ['at://bot.elsewhere.example']
  assert.equal((await lookUp(pds.call, ME, REMOTE)).declares, false)
  await assert.rejects(endorse(pds.call, ME, REMOTE, REMOTE), /no longer declares/)
  // Declares someone else.
  pds.docs[REMOTE].alsoKnownAs = ['at://bot.elsewhere.example', declaration(OTHER)]
  assert.equal((await lookUp(pds.call, ME, REMOTE)).declares, false)
  await assert.rejects(endorse(pds.call, ME, REMOTE, REMOTE), /no longer declares/)
  assert.ok(!pds.log.includes('com.atproto.repo.createRecord'))
  // Endorsed while declared, then withdrawn.
  pds.docs[REMOTE].alsoKnownAs = ['at://bot.elsewhere.example', declaration(ME)]
  await endorse(pds.call, ME, REMOTE, REMOTE)
  pds.docs[REMOTE].alsoKnownAs = ['at://bot.elsewhere.example']
  assert.deepEqual((await listEndorsements(pds.call, ME)).entries.map(e => e.status), ['stale'])
})

test('a mismatched identity answer is refused, and a failed one is reported, never guessed', async () => {
  const pds = fakePds()
  pds.lying[REMOTE] = { did: OTHER, handle: 'other.test', didDoc: pds.docs[OTHER] }
  await assert.rejects(lookUp(pds.call, ME, REMOTE), /did not match/)
  pds.lying[REMOTE] = { did: REMOTE, handle: 'bot.elsewhere.example', didDoc: { ...pds.docs[REMOTE], id: OTHER } }
  await assert.rejects(lookUp(pds.call, ME, REMOTE), /did not match/)
  pds.lying[REMOTE] = { did: REMOTE, didDoc: pds.docs[REMOTE] }
  assert.deepEqual(await lookUp(pds.call, ME, REMOTE), { did: REMOTE, handle: undefined, declares: true })
  delete pds.lying[REMOTE]

  // The server must have verified the handle, and it must resolve back here too.
  pds.handles['bot.elsewhere.example'] = OTHER
  assert.equal((await lookUp(pds.call, ME, REMOTE)).handle, undefined)
  pds.handles['bot.elsewhere.example'] = REMOTE

  pds.failing.add(REMOTE)
  await assert.rejects(lookUp(pds.call, ME, REMOTE), /Could not resolve/)
  await assert.rejects(endorse(pds.call, ME, REMOTE, REMOTE), /Could not resolve/)
  assert.ok(!pds.log.includes('com.atproto.repo.createRecord'))
  pds.records.set(REMOTE, { $type: 'link.ident.endorsement', agent: REMOTE })
  pds.records.set(AGENT, { $type: 'link.ident.endorsement', agent: AGENT })
  assert.deepEqual((await listEndorsements(pds.call, ME)).entries.map(e => [e.rkey, e.status]), [[REMOTE, 'unavailable'], [AGENT, 'paired']])
})

test('removal needs confirmation, deletes only that record, and the agent is no longer listed', async () => {
  const pds = fakePds()
  await endorse(pds.call, ME, AGENT, AGENT)
  await assert.rejects(removeEndorsement(pds.call, ME, AGENT, OTHER), /Confirm/)
  assert.ok(pds.records.has(AGENT))
  await removeEndorsement(pds.call, ME, AGENT, AGENT)
  assert.ok(!pds.records.has(AGENT))
  assert.deepEqual(await listEndorsements(pds.call, ME), { entries: [], more: false })
})

test('every row has its own action, unverified agents are labelled as claims, and there is no bulk action', () => {
  const removed: string[] = []
  const list = renderToStaticMarkup(createElement(EndorsementList, {
    entries: [{ rkey: AGENT, did: AGENT, handle: 'agent.test', status: 'paired' }, { rkey: OTHER, did: OTHER, status: 'stale' }],
    onRemove: rkey => removed.push(rkey),
  }))
  assert.match(list, /Paired: you endorse it and it declares you/)
  assert.match(list, /Stale: the agent no longer declares you/)
  assert.equal(list.match(/>Remove</g)?.length, 2)
  assert.equal(list.match(/class="btn sm"/g)?.length, 2)

  const candidates = renderToStaticMarkup(createElement(CandidateList, {
    candidates: [{ did: AGENT, handle: 'agent.test', declares: true }, { did: OTHER, declares: false }],
    onEndorse: () => {},
  }))
  assert.match(candidates, /Claims to be your agent/)
  assert.equal(candidates.match(/Endorse…/g)?.length, 1)
  assert.match(candidates, /Does not declare you/)
  assert.doesNotMatch(list + candidates, />(Endorse|Remove) (all|every)/i)
  assert.match(renderToStaticMarkup(createElement(EndorsementList, { entries: [], onRemove: () => {} })), /not endorsed any agents/)
})

const writes = (pds: ReturnType<typeof fakePds>) => pds.log.filter(m => m === 'com.atproto.repo.createRecord').length

test('a declared agent is linked only after the exact DID is confirmed', async () => {
  const pds = fakePds()
  pds.cached[AGENT] = { id: AGENT, alsoKnownAs: ['at://agent.test'] }
  assert.deepEqual(await checkLink(pds.call, ME, AGENT), { step: 'confirm', handle: 'agent.test' })
  assert.deepEqual(pds.refreshed, [AGENT])
  assert.equal((await confirmLink(pds.call, ME, AGENT, OTHER)).failed, true)
  assert.equal(writes(pds), 0)
  assert.deepEqual(await confirmLink(pds.call, ME, AGENT, AGENT), { state: { step: 'linked' }, failed: false })
  assert.equal(writes(pds), 1)
})

test('an unreachable or lagging directory is unconfirmed and writes nothing', async () => {
  const pds = fakePds()
  pds.net.down = true
  assert.deepEqual(await checkLink(pds.call, ME, AGENT), { step: 'unconfirmed' })
  // It went down between the check and the confirmation.
  assert.deepEqual(await confirmLink(pds.call, ME, AGENT, AGENT), { state: { step: 'unconfirmed' }, failed: true })
  assert.equal(writes(pds), 0)
  pds.net.down = false
  pds.refreshFailing.add(AGENT)
  assert.deepEqual(await checkLink(pds.call, ME, AGENT), { step: 'unconfirmed' })
  pds.refreshFailing.delete(AGENT)
  assert.equal((await checkLink(pds.call, ME, AGENT)).step, 'confirm')
})

test('a lost endorsement response is settled by reading back', async () => {
  const pds = fakePds()
  pds.net.loseWrites = true
  assert.deepEqual(await confirmLink(pds.call, ME, AGENT, AGENT), { state: { step: 'linked' }, failed: false })
  assert.equal(writes(pds), 1)

  const refused = fakePds()
  refused.net.refuseWrites = true
  const result = await confirmLink(refused.call, ME, AGENT, AGENT)
  assert.equal(result.failed, true)
  assert.equal(result.state.step, 'confirm')
})

test('only the server list says linked, and an existing record is never offered again', async () => {
  const pds = fakePds()
  pds.records.set(AGENT, { $type: 'link.ident.endorsement', agent: AGENT })
  pds.net.listDown = true
  assert.deepEqual(await checkLink(pds.call, ME, AGENT), { step: 'endorsed' })
  pds.records.set(AGENT, { $type: 'link.ident.endorsement', agent: OTHER })
  assert.deepEqual(await checkLink(pds.call, ME, AGENT), { step: 'invalidRecord' })
  // An unreadable repository is not an absent endorsement.
  pds.net.readDown = true
  assert.deepEqual(await checkLink(pds.call, ME, AGENT), { step: 'unconfirmed' })
})

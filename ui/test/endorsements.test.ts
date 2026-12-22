import assert from 'node:assert/strict'
import { test } from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import {
  declaration, endorse, endorsementWrite, listEndorsements, lookUp, parseTarget, removeEndorsement, type Call,
} from '../src/lib/endorsements.ts'
import { CandidateList, EndorsementList } from '../src/pages/account/EndorsementList.ts'

const ME = 'did:plc:testprincipalaaaaaaaaaaa'
const AGENT = 'did:plc:testagentbbbbbbbbbbbbbbb'
const OTHER = 'did:plc:testagentccccccccccccccc'
const GONE = 'did:plc:testagentddddddddddddddd'

/** A fake PDS: DID documents, handles and the principal's endorsement records. Logs every call. */
function fakePds() {
  const docs: Record<string, any> = {
    [ME]: { id: ME, alsoKnownAs: ['at://me.test'] },
    [AGENT]: { id: AGENT, alsoKnownAs: ['at://agent.test', declaration(ME)] },
    [OTHER]: { id: OTHER, alsoKnownAs: ['at://other.test'] },
  }
  const handles: Record<string, string> = { 'agent.test': AGENT, 'other.test': OTHER, 'me.test': ME, 'liar.test': AGENT }
  const records = new Map<string, unknown>()
  const log: string[] = []
  const flight = { now: 0, max: 0 }
  const call = (async (method: string, { params, body }: { params?: Record<string, string>; body?: any }) => {
    log.push(method)
    flight.max = Math.max(flight.max, ++flight.now)
    await new Promise(r => setImmediate(r))
    flight.now--
    switch (method) {
      case 'com.atproto.identity.resolveHandle':
        if (!handles[params!.handle]) throw new Error('Unable to resolve handle')
        return { did: handles[params!.handle] }
      case 'com.atproto.identity.resolveDid':
        if (!docs[params!.did]) throw new Error('DID not found')
        return { didDoc: docs[params!.did] }
      case 'com.atproto.repo.createRecord':
        assert.equal(body.repo, ME)
        if (records.has(body.rkey)) throw new Error('Record already exists')
        records.set(body.rkey, body.record)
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
  return { call, docs, records, log, flight }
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

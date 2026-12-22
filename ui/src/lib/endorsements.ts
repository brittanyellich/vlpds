// Principal-side ident.link endorsements. An agent declares its principal in
// its own DID document (https://ident.link/agent-of/<principal>); the principal
// endorses it back with link.ident.endorsement/<agent DID> in their own repo.
// This module checks declarations and builds the exact record verify_pair
// expects. It never endorses a handle, never writes more than one record per
// call, and treats every agent it has not seen declare the principal as a claim.

export const COLLECTION = 'link.ident.endorsement'
export const DECLARATION_PREFIX = 'https://ident.link/agent-of/'
const PLC_DID = /^did:plc:[a-z2-7]{24}$/
const HANDLE = /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$/
const MAX_PAGES = 10
const PAGE = 100
const CHECKS_AT_ONCE = 4

/** Session-bound XRPC call. The caller derives the principal from the session. */
export type Call = <T>(method: string, options: { params?: Record<string, string>; body?: unknown }) => Promise<T>

export type Lookup = {
  did: string
  /** Only set when the agent's DID document confirms this handle. */
  handle?: string
  declares: boolean
}

export type EntryStatus = 'paired' | 'stale' | 'unavailable' | 'malformed'
export type Entry = { rkey: string; did?: string; handle?: string; status: EntryStatus }

export function declaration(principal: string) {
  return `${DECLARATION_PREFIX}${principal}`
}

/** The record verify_pair accepts, and nothing else. */
export function endorsementRecord(agent: string) {
  return { $type: COLLECTION, agent }
}

/** The createRecord body for one endorsement. rkey is the agent DID, never a handle. */
export function endorsementWrite(principal: string, agent: string) {
  if (!PLC_DID.test(agent) || !PLC_DID.test(principal) || agent === principal) throw new Error('Endorse a did:plc agent other than yourself')
  return { repo: principal, collection: COLLECTION, rkey: agent, record: endorsementRecord(agent), validate: false }
}

/** A typed handle or did:plc, or an error message for the form. */
export function parseTarget(input: string): { did: string } | { handle: string } | { error: string } {
  const value = input.trim().replace(/^@/, '').toLowerCase()
  if (!value) return { error: 'Enter the agent’s handle or DID.' }
  if (value.startsWith('did:')) return PLC_DID.test(value) ? { did: value } : { error: 'Enter a did:plc DID (24 characters after did:plc:).' }
  return HANDLE.test(value) ? { handle: value } : { error: 'That is not a valid handle or DID.' }
}

function aliases(doc: any): string[] {
  const list = doc?.alsoKnownAs
  return Array.isArray(list) && list.length <= 128 ? list.filter((x): x is string => typeof x === 'string') : []
}

type Identity = { doc: any; handle?: string }

/**
 * The agent's DID document as this PDS resolves it, for agents on any PDS
 * (resolveDid only answers for accounts hosted here). resolveIdentity may
 * answer from the PDS's cache; `refresh` uses refreshIdentity instead, which
 * re-resolves without the cache. Called with the principal's session for
 * another account's DID, refreshIdentity announces nothing.
 */
async function resolveDoc(call: Call, did: string, refresh = false): Promise<Identity> {
  const res = refresh
    ? await call<{ did?: unknown; handle?: unknown; didDoc?: any }>('com.atproto.identity.refreshIdentity', { body: { identifier: did } })
    : await call<{ did?: unknown; handle?: unknown; didDoc?: any }>('com.atproto.identity.resolveIdentity', { params: { identifier: did } })
  if (res?.did !== did || res.didDoc?.id !== did) throw new Error('The agent’s identity did not match its DID')
  const handle = typeof res.handle === 'string' ? res.handle.toLowerCase() : undefined
  return { doc: res.didDoc, handle: handle === 'handle.invalid' ? undefined : handle }
}

/**
 * The first at:// handle in the DID document, only if the PDS also verified it
 * and it resolves back to the same DID.
 */
async function verifiedHandle(call: Call, did: string, identity: Identity): Promise<string | undefined> {
  const handle = aliases(identity.doc).find(a => a.startsWith('at://'))?.slice(5).toLowerCase()
  if (!handle || handle !== identity.handle) return
  try {
    const back = await call<{ did?: string }>('com.atproto.identity.resolveHandle', { params: { handle } })
    return back?.did === did ? handle : undefined
  } catch {
    return
  }
}

/**
 * Resolve the agent and check whether its DID document declares `principal`.
 * `refresh` bypasses the PDS's identity cache.
 */
export async function lookUp(call: Call, principal: string, input: string, refresh = false): Promise<Lookup> {
  const target = parseTarget(input)
  if ('error' in target) throw new Error(target.error)
  let did: string
  if ('did' in target) did = target.did
  else {
    const resolved = await call<{ did?: string }>('com.atproto.identity.resolveHandle', { params: { handle: target.handle } })
    if (typeof resolved?.did !== 'string' || !PLC_DID.test(resolved.did)) throw new Error('That handle does not resolve to a did:plc account')
    did = resolved.did
  }
  if (did === principal) throw new Error('That is your own account. Enter your agent’s handle or DID.')
  const identity = await resolveDoc(call, did, refresh)
  const handle = await verifiedHandle(call, did, identity)
  return {
    did,
    handle: 'did' in target || handle === target.handle ? handle : undefined,
    declares: aliases(identity.doc).includes(declaration(principal)),
  }
}

/**
 * Write one endorsement after the person confirmed this exact DID. The
 * declaration is rechecked just before the write without the PDS's identity
 * cache; if that check fails for any reason nothing is written. createRecord
 * refuses an existing rkey, so a stale form never overwrites anything.
 */
export async function endorse(call: Call, principal: string, agent: string, confirmedDid: string) {
  if (confirmedDid !== agent) throw new Error('Confirm the agent DID before endorsing')
  const body = endorsementWrite(principal, agent)
  let again: Lookup
  try {
    again = await lookUp(call, principal, agent, true)
  } catch (e) {
    throw new Error(`Could not recheck the agent’s identity (${e instanceof Error ? e.message : String(e)}). Nothing was written.`)
  }
  if (!again.declares) throw new Error('This agent no longer declares you as its principal. Nothing was written.')
  return call<{ uri: string; cid: string }>('com.atproto.repo.createRecord', { body })
}

/** Remove one endorsement by its record key. */
export async function removeEndorsement(call: Call, principal: string, rkey: string, confirmedRkey: string) {
  if (confirmedRkey !== rkey) throw new Error('Confirm which endorsement to remove')
  await call('com.atproto.repo.deleteRecord', { body: { repo: principal, collection: COLLECTION, rkey } })
}

/** Map with at most `limit` calls in flight, keeping input order. */
async function mapLimited<T, R>(items: T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length)
  let next = 0
  const worker = async () => {
    while (next < items.length) {
      const i = next++
      out[i] = await fn(items[i])
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker))
  return out
}

/**
 * The principal's endorsement records, each with its declaration checked again.
 * Reads at most `maxPages` pages; `more` says records were left unread.
 */
export async function listEndorsements(call: Call, principal: string, maxPages = MAX_PAGES): Promise<{ entries: Entry[]; more: boolean }> {
  const records: { uri: string; value: unknown }[] = []
  let cursor: string | undefined
  for (let page = 0; page < maxPages; page++) {
    const params: Record<string, string> = { repo: principal, collection: COLLECTION, limit: String(PAGE) }
    if (cursor) params.cursor = cursor
    const res = await call<{ records?: { uri: string; value: unknown }[]; cursor?: string }>('com.atproto.repo.listRecords', { params })
    records.push(...(res.records ?? []))
    cursor = res.cursor
    if (!res.records?.length) cursor = undefined
    if (!cursor) break
  }
  const entries = await mapLimited(records, CHECKS_AT_ONCE, async ({ uri, value }) => {
    const rkey = uri.split('/').pop() ?? ''
    const v = value as Record<string, unknown> | null
    const exact = !!v && Object.keys(v).length === 2 && v.$type === COLLECTION && v.agent === rkey && PLC_DID.test(rkey)
    if (!exact) return { rkey, status: 'malformed' as const }
    try {
      const identity = await resolveDoc(call, rkey)
      return {
        rkey, did: rkey,
        handle: await verifiedHandle(call, rkey, identity),
        status: aliases(identity.doc).includes(declaration(principal)) ? 'paired' as const : 'stale' as const,
      }
    } catch {
      return { rkey, did: rkey, status: 'unavailable' as const }
    }
  })
  return { entries, more: !!cursor }
}

// Linking a newly created agent, whose genesis operation may already declare
// the owner: read what the network shows, then endorse the DID the person confirmed.

/**
 * `unconfirmed` never means "not declared": while the directory is unreachable
 * the PDS answers with its own document, which can't show a declaration.
 */
export type LinkState =
  | { step: 'linked' }
  | { step: 'endorsed' }
  | { step: 'invalidRecord' }
  | { step: 'confirm'; handle?: string }
  | { step: 'unconfirmed' }

type Endorsement = 'present' | 'invalid' | 'absent'

async function readEndorsement(call: Call, owner: string, agent: string): Promise<Endorsement> {
  try {
    const { value } = await call<{ value?: Record<string, unknown> }>('com.atproto.repo.getRecord', {
      params: { repo: owner, collection: COLLECTION, rkey: agent },
    })
    const expected = endorsementRecord(agent)
    return value && Object.keys(value).length === 2 && value.$type === expected.$type && value.agent === expected.agent ? 'present' : 'invalid'
  } catch (cause) {
    if ((cause as { error?: unknown })?.error === 'RecordNotFound') return 'absent'
    throw cause
  }
}

/** Only the server's own two-way check (listAgents) counts as linked. */
export async function checkLink(call: Call, owner: string, agent: string): Promise<LinkState> {
  try {
    const { agents } = await call<{ agents?: { did?: unknown }[] }>('vlpds.agent.listAgents', {})
    if (agents?.some(a => a.did === agent)) return { step: 'linked' }
  } catch {
    // The steps below still say how far linking got.
  }
  try {
    const endorsement = await readEndorsement(call, owner, agent)
    if (endorsement !== 'absent') return { step: endorsement === 'present' ? 'endorsed' : 'invalidRecord' }
    const found = await lookUp(call, owner, agent, true)
    return found.declares ? { step: 'confirm', handle: found.handle } : { step: 'unconfirmed' }
  } catch {
    return { step: 'unconfirmed' }
  }
}

/**
 * Endorse the DID the person confirmed, then read back the result. A lost
 * response can still have written the record, so the read decides, and `failed`
 * is set only when it finds no endorsement.
 */
export async function confirmLink(call: Call, owner: string, agent: string, confirmedDid: string): Promise<{ state: LinkState; failed: boolean }> {
  let failed = false
  try {
    await endorse(call, owner, agent, confirmedDid)
  } catch {
    failed = true
  }
  const state = await checkLink(call, owner, agent)
  return { state, failed: failed && (state.step === 'confirm' || state.step === 'unconfirmed') }
}

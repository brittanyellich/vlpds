// One authority-authored record on the member's own PDS. No persistent state.
import { pathToFileURL } from 'node:url'
import { P256Keypair } from '@atproto/crypto'
import { createSpaceSigHeaders, encapsulate, formatMacRequest, RECORD_MAC_PROFILE,
  verifyRecordMac, verifySpaceToken } from '@atproto/space'
import { cidForLex } from '@atproto/lex-cbor'
import { jsonToLex } from '@atproto/lex-json'
import { boundedFetch, withGrant } from './login.mjs'
import { plan } from './space-check.mjs'

export function sharedPlan(input) {
  const { did, space, records } = input
  if (typeof did !== 'string' || !/^did:plc:[a-z2-7]{24}$/.test(did)) throw new Error('Invalid member')
  const owner = space.split('/')[1]
  if (owner === did || records.length !== 1) throw new Error('Expected one shared document')
  const { base, targets, scope } = plan({ ...input, did: owner })
  return { base, did, owner, space, target: targets[0], scope: scope.replace('action=read_self', 'action=read') }
}

async function json(response) {
  if (!response.ok) throw new Error('Request failed')
  return response.json()
}

async function resolveKeys(base, owner, send) {
  const request = boundedFetch(base, owner, send)
  const doc = await json(await request('https://plc.directory/' + owner))
  const matches = (id, name) => id === '#' + name || id === owner + '#' + name
  const pds = doc.service.find(s => matches(s.id, 'atproto_pds'))
  if (doc.id !== owner || pds?.serviceEndpoint !== base) throw new Error('Unexpected authority')
  function key(name) {
    const method = doc.verificationMethod.find(m => matches(m.id, name))
    if (!method?.publicKeyMultibase || method.controller !== owner) throw new Error('Unknown key')
    return 'did:key:' + method.publicKeyMultibase
  }
  return key
}

async function credentialFor(session, { base, did, owner, space, scope }, send) {
  const info = await session.getTokenInfo(false)
  if (info.expired || info.sub !== did || info.iss !== base || ![base, base + '/'].includes(info.aud) ||
      info.scope !== scope) throw new Error('Unexpected grant')
  const request = boundedFetch(base, owner, send)
  const key = await resolveKeys(base, owner, send)
  const keypair = await P256Keypair.create()
  const { token } = await json(await session.fetchHandler(
    '/xrpc/com.atproto.space.getDelegationToken?' + new URLSearchParams({ space }),
    { method: 'GET', redirect: 'error' }))
  if (!token || typeof token !== 'string') throw new Error('Missing delegation')
  const { credential, spaceRev } = await json(await request(base + '/xrpc/com.atproto.space.authorizeSpaceSync', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ space, credentialKey: keypair.did(), delegationToken: token })
  }))
  const { payload } = await verifySpaceToken('credential', credential, {
    sub: space, getSigningKey(iss) {
      if (iss !== owner) throw new Error('Unexpected issuer')
      return key('atproto')
    }
  })
  if (payload.cnf?.kid !== keypair.did()) throw new Error('Wrong holder')
  return { credential, keypair, spaceRev, request, key }
}

// Owner-only snapshot transport. Neither the delegation nor the Space credential
// leaves this closure. Never forward a credential to a different origin.
export async function ownerSource(session, binding, send) {
  const { base, owner, space, did } = binding
  if (owner !== did) throw Error('Owner required')
  const { credential, keypair, spaceRev, request } = await credentialFor(session, binding, send)
  const path = (method, params) => '/xrpc/com.atproto.' + method + '?' + new URLSearchParams({ space, ...params })
  const account = async (method, params) => json(await session.fetchHandler(path(method, params),
    { method: 'GET', redirect: 'error' }))
  async function signed(method, audience, params) {
    const { headers } = await createSpaceSigHeaders({
      keypair, audience, authorization: 'Atproto-Space-Credential ' + credential
    })
    return json(await request(base + path(method, params), { headers }))
  }
  return {
    spaceRev,
    policy: () => account('space.getSpace', {}),
    members: params => account('memberspace.listMembers', params),
    writers: params => signed('space.listWriters', owner, params),
    records: params => signed('space.listRecords', params.repo, params),
  }
}

export async function openSignedReader(session, binding, send = fetch) {
  const { base, owner } = binding
  const { credential, keypair, request, key } = await credentialFor(session, binding, send)
  const keys = new Map([[owner, key]])
  return async (author, collection, target) => {
    if (!keys.has(author)) keys.set(author, await resolveKeys(base, author, send))
    const kem = await encapsulate(keys.get(author)('atproto_kem'))
    const { headers } = await createSpaceSigHeaders({
      keypair, audience: author, authorization: 'Atproto-Space-Credential ' + credential
    })
    headers['accept-signature'] = formatMacRequest(RECORD_MAC_PROFILE, kem.keyShare)
    const res = await request(base + target.path, { headers })
    const row = await json(res)
    const cid = await cidForLex(jsonToLex(row.value))
    if (row.uri !== target.uri || row.cid !== target.cid || String(cid) !== target.cid ||
        row.value?.$type !== collection) throw new Error('Record mismatch')
    verifyRecordMac(target.uri, cid, { ...kem, headers: res.headers })
    return row.value
  }
}

export async function checkShared(session, check, send = fetch) {
  const read = await openSignedReader(session, check, send)
  await read(check.owner, 'social.crate.experimental.document', check.target)
  return 1
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    let input = ''
    for await (const chunk of process.stdin) {
      input += chunk
      if (input.length > 65536) throw new Error()
    }
    const check = sharedPlan(JSON.parse(input))
    const { base, did, scope } = check
    await withGrant(base, did, scope, boundedFetch(base, did), session => checkShared(session, check),
      undefined, link => console.error('Approve read for one entire Space locally:', link))
    console.log('Verified one shared document. Revocation requested.')
  } catch {
    console.error('Shared check incomplete. Verify scope, authority and snapshot.')
    process.exitCode = 1
  }
}

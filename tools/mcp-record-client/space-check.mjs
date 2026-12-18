// One-shot, metadata-only report. No private values or credentials are logged.
import { cidForLex } from '@atproto/lex-cbor'
import { jsonToLex } from '@atproto/lex-json'
import { pathToFileURL } from 'node:url'
import { boundedFetch, withGrant } from './login.mjs'

const collection = 'social.crate.experimental.document'
const type = 'social.crate.experimental.documents'
const plc = /^did:plc:[a-z2-7]{24}$/

export function plan(input) {
  return ownPlan(input, type, collection, key => /^[a-z2-7]{13}$/.test(key))
}

export function workPlan(input) {
  if (input.app === 'planner') {
    if (input.space.split('/')[1] !== input.did) throw new Error('Expected a personal notebook')
    return ownPlan(input, 'social.crate.planner.notebook', 'social.crate.planner.task',
      key => /^[234567abcdefghij][a-z2-7]{12}$/.test(key))
  }
  if (input.app !== 'projects' || typeof input.board !== 'string' || !/^[a-z0-9-]{1,64}$/.test(input.board))
    throw new Error('Expected one Projects board')
  const prefix = input.board + '-'
  return ownPlan(input, 'social.crate.projects.boardSpace', 'social.crate.projects.event', key => {
    const revision = key.slice(prefix.length)
    return key.startsWith(prefix) && /^(0|[1-9][0-9]*)$/.test(revision) && Number.isSafeInteger(Number(revision))
  })
}

function ownPlan({ base, did, space, records }, type, collection, validKey) {
  if (typeof base !== 'string' || !/^https:\/\/[a-z0-9.-]+$/.test(base) || new URL(base).origin !== base ||
      typeof did !== 'string' || !plc.test(did) || typeof space !== 'string') throw new Error('Invalid target')
  const [scheme, authority, kind, key, ...extra] = space.split('/')
  if (scheme !== 'at:space' || !plc.test(authority) || kind !== type || !key || !/^[a-zA-Z0-9_-]{1,128}$/.test(key) || extra.length)
    throw new Error('Expected one named Space')
  if (!Array.isArray(records) || !records.length || records.length > 32) throw new Error('Expected 1–32 records')
  const prefix = [space, did, collection, ''].join('/')
  const seen = new Set()
  const targets = records.map(({ uri, cid }) => {
    if (typeof uri !== 'string' || !uri.startsWith(prefix) || seen.has(uri) ||
        typeof cid !== 'string' || !/^bafy[a-z2-7]{55}$/.test(cid)) throw new Error('Unexpected record')
    const rkey = uri.slice(prefix.length)
    if (!validKey(rkey)) throw new Error('Invalid record key')
    seen.add(uri)
    const params = new URLSearchParams({ repo: did, space, collection, rkey })
    return { path: '/xrpc/com.atproto.space.getRecord?' + params, uri, cid, rkey }
  })
  return { base, did, targets, collection, scope: `atproto space:${type}?authority=${authority}&skey=${key}&action=read_self` }
}

export async function compare(session, { base, did, targets, collection, scope }) {
  for (const { path, uri, cid, rkey } of targets) {
    const info = await session.getTokenInfo()
    if (info.expired || info.sub !== did || info.iss !== base || ![base, base + '/'].includes(info.aud) ||
        info.scope !== scope) throw new Error('Unexpected grant')
    const res = await session.fetchHandler(path, { method: 'GET', redirect: 'error' })
    if (!res.ok) throw new Error('Read failed')
    const row = await res.json()
    if (row.uri !== uri || row.cid !== cid || row.value?.$type !== collection ||
        String(await cidForLex(jsonToLex(row.value))) !== cid) throw new Error('Record mismatch')
    if (collection === 'social.crate.projects.event') {
      const event = row.value.event
      const revision = event?.change?.revision
      if (!Number.isSafeInteger(revision) || revision < 0 || typeof event.board !== 'string' ||
          event.board + '-' + revision !== rkey) throw new Error('Unexpected event revision')
    }
  }
  return targets.length
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    let input = ''
    for await (const chunk of process.stdin) {
      input += chunk
      if (input.length > 65536) throw new Error()
    }
    const check = plan(JSON.parse(input))
    const { base, did, scope } = check
    await withGrant(base, did, scope, boundedFetch(base, did), async session => {
      const count = await compare(session, check)
      console.log('Verified private document CIDs:', count)
    }, undefined, link => console.error('Approve read_self for one Space locally:', link))
    console.log('Local session cleared and revocation requested.')
  } catch {
    console.error('Check incomplete. Verify target, consent and current Crate metadata.')
    process.exitCode = 1
  }
}

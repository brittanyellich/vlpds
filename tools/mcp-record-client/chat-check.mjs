// Compare one bounded, independently supplied atagents.chat history sample.
import { pathToFileURL } from 'node:url'
import { boundedFetch, withGrant } from './login.mjs'
import { openSignedReader } from './shared-check.mjs'

const plc = /^did:plc:[a-z2-7]{24}$/
const collection = 'chat.atagents.message'
const type = 'chat.atagents.roomSpace'

export function chatPlan({ base, did, space, messages }) {
  if (typeof base !== 'string' || !/^https:\/\/[a-z0-9.-]+$/.test(base) || new URL(base).origin !== base ||
      typeof did !== 'string' || !plc.test(did) || typeof space !== 'string') throw new Error('Invalid target')
  const [scheme, owner, kind, key, ...extra] = space.split('/')
  if (scheme !== 'at:space' || kind !== type || !plc.test(owner) || !key ||
      !/^[a-zA-Z0-9_-]{1,128}$/.test(key) || extra.length) throw new Error('Expected one room')
  if (!Array.isArray(messages) || !messages.length || messages.length > 16) throw new Error('Expected 1–16 messages')
  const seen = new Set()
  const targets = messages.map(({ authorDid, messageId, cid }) => {
    if (typeof authorDid !== 'string' || !plc.test(authorDid) ||
        typeof messageId !== 'string' || !/^[a-z0-9]{1,64}$/.test(messageId) ||
        typeof cid !== 'string' || !/^bafy[a-z2-7]{55}$/.test(cid)) throw new Error('Invalid message')
    const uri = [space, authorDid, collection, messageId].join('/')
    if (seen.has(uri)) throw new Error('Duplicate message')
    seen.add(uri)
    const params = new URLSearchParams({ space, repo: authorDid, collection, rkey: messageId })
    return { authorDid, messageId, uri, cid, path: '/xrpc/com.atproto.space.getRecord?' + params }
  })
  return { base, did, space, owner, targets, scope: `atproto space:${type}?authority=${owner}&skey=${key}&action=read` }
}

export async function checkChat(session, check, send = fetch) {
  const read = await openSignedReader(session, check, send)
  let previous
  for (const target of check.targets) {
    const { createdAt, text } = await read(target.authorDid, collection, target)
    if (typeof createdAt !== 'string' || !Number.isFinite(Date.parse(createdAt)) ||
        typeof text !== 'string' || !text) throw new Error('Invalid message')
    // Match the Chat application's timestamp, author, message ID ordering.
    if (previous && (previous.createdAt.localeCompare(createdAt) ||
        previous.authorDid.localeCompare(target.authorDid) ||
        previous.messageId.localeCompare(target.messageId)) > 0) throw new Error('Unexpected order')
    previous = { createdAt, authorDid: target.authorDid, messageId: target.messageId }
  }
  return check.targets.length
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    let input = ''
    for await (const chunk of process.stdin) {
      input += chunk
      if (input.length > 65536) throw new Error()
    }
    const check = chatPlan(JSON.parse(input))
    const { base, did, scope } = check
    await withGrant(base, did, scope, boundedFetch(base, did),
      session => checkChat(session, check), undefined,
      link => console.error('Approve read for one entire Chat room locally:', link))
    console.log('Verified Chat messages:', check.targets.length, 'Revocation requested.')
  } catch {
    console.error('Chat verification incomplete. Check consent, room, authors and snapshot.')
    process.exitCode = 1
  }
}

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { P256Keypair } from '@atproto/crypto'
import { cidForLex } from '@atproto/lex-cbor'
import { createSpaceCredential, createRecordMacHeaders, decapsulate, parseMacRequest,
  RECORD_MAC_PROFILE, verifyCredentialSig } from '@atproto/space'
import { chatPlan, checkChat } from './chat-check.mjs'

const base = 'https://pds.example'
const did = 'did:plc:aaaaaaaaaaaaaaaaaaaaaaaa'
const owner = 'did:plc:bbbbbbbbbbbbbbbbbbbbbbbb'
const space = 'at:space/' + owner + '/chat.atagents.roomSpace/demo'
const value = { $type: 'chat.atagents.message', text: 'private fixture', createdAt: '2026-12-18T18:00:00Z' }
const cid = String(await cidForLex(value))
const messages = [did, owner].map(authorDid => ({ authorDid, messageId: 'm1', cid }))
const input = { base, did, space, messages }

test('one exact room and bounded unique messages without retaining text', () => {
  const plan = chatPlan({ ...input, messages: [{ ...messages[0], text: value.text }] })
  assert.equal(plan.scope, 'atproto space:chat.atagents.roomSpace?authority=' + owner + '&skey=demo&action=read')
  assert.equal(JSON.stringify(plan).includes(value.text), false)
  for (const room of [space + '/x', space + '&action=create', space.slice(0, -5), space.replace('demo', '*')])
    assert.throws(() => chatPlan({ ...input, space: room }))
  for (const sample of [[], Array(17).fill(messages[0]), [...messages, messages[0]],
    [{ ...messages[0], messageId: 'a&repo=b' }], [{ ...messages[0], authorDid: '*' }]])
    assert.throws(() => chatPlan({ ...input, messages: sample }))
})

async function run(fault) {
  const plan = chatPlan({ ...input, messages: fault === 'order' ? [...messages].reverse() : messages })
  const signer = await P256Keypair.create()
  const keys = new Map([[owner, await P256Keypair.create()], [did, await P256Keypair.create()]])
  let holder
  const session = {
    getTokenInfo: () => ({ sub: did, iss: base, aud: base, scope: plan.scope + (fault === 'scope' ? ' extra' : '') }),
    fetchHandler(path) {
      assert.equal(path, '/xrpc/com.atproto.space.getDelegationToken?' + new URLSearchParams({ space }))
      return Response.json({ token: 'fixture' })
    }
  }
  return checkChat(session, plan, async req => {
    const url = new URL(req.url)
    if (url.origin === 'https://plc.directory') {
      const id = url.pathname.slice(1)
      return Response.json({ id, service: [{ id: '#atproto_pds',
        serviceEndpoint: fault === 'host' && id === did ? 'https://other.example' : base }],
        verificationMethod: [signer, keys.get(id)].map((k, i) => ({
          id: i ? '#atproto_kem' : '#atproto', controller: id, publicKeyMultibase: k.did().slice(8)
        })) })
    }
    if (req.method === 'POST') {
      assert.equal(req.url, base + '/xrpc/com.atproto.space.authorizeSpaceSync')
      assert.equal(holder, undefined)
      const body = await req.json()
      assert.equal(body.space, space)
      holder = body.credentialKey
      return Response.json({ credential: await createSpaceCredential({ iss: owner, sub: space,
        keyId: holder, keypair: signer }) })
    }
    assert.equal(req.method, 'GET')
    assert.equal(url.pathname, '/xrpc/com.atproto.space.getRecord')
    assert.equal(url.searchParams.get('space'), space)
    const author = url.searchParams.get('repo')
    const uri = [space, author, value.$type, 'm1'].join('/')
    await verifyCredentialSig(Object.fromEntries(req.headers), holder)
    const mac = parseMacRequest(req.headers.get('accept-signature'), RECORD_MAC_PROFILE)
    const { headers } = createRecordMacHeaders(uri, cid, {
      ...mac, sharedSecret: decapsulate(keys.get(fault === 'key' ? owner : author), mac.keyShare)
    })
    return Response.json({ uri, cid, value: fault === 'body' ? { ...value, text: 'changed' } : value }, { headers })
  })
}

test('same message ID under different authors, signed with separate keys', async () => {
  assert.equal(await run(), 2)
})
for (const [fault, reason] of [['scope', /Unexpected grant/], ['host', /Unexpected authority/],
  ['body', /Record mismatch/], ['order', /Unexpected order/], ['key', /mac|signature/i]]) {
  test('refuse invalid ' + fault, async () => assert.rejects(run(fault), reason))
}

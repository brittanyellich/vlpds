import assert from 'node:assert/strict'
import { test } from 'node:test'
import { cidForLex } from '@atproto/lex-cbor'
import { sharedPlan, checkShared } from './shared-check.mjs'

const base = 'https://pds.example'
const did = 'did:plc:aaaaaaaaaaaaaaaaaaaaaaaa'
const owner = 'did:plc:bbbbbbbbbbbbbbbbbbbbbbbb'
const space = 'at:space/' + owner + '/social.crate.experimental.documents/one'
const value = { $type: 'social.crate.experimental.document', text: 'private fixture' }
const uri = space + '/' + owner + '/' + value.$type + '/3jzfcijpj2z2a'
const cid = String(await cidForLex(value))
const input = { base, did, space, records: [{ uri, cid }] }
const check = sharedPlan(input)
import { P256Keypair } from '@atproto/crypto'
import { createSpaceCredential, createRecordMacHeaders, decapsulate, parseMacRequest,
  RECORD_MAC_PROFILE, verifyCredentialSig } from '@atproto/space'

async function run(fault) {
  let holder
  const signer = await P256Keypair.create()
  const kem = await P256Keypair.create()
  const session = {
    getTokenInfo: () => ({ sub: did, iss: base, aud: base, scope: fault === 'scope' ? 'atproto' : check.scope }),
    fetchHandler(path) {
      assert.equal(path, '/xrpc/com.atproto.space.getDelegationToken?' + new URLSearchParams({ space }))
      return Response.json({ token: 'fixture' })
    }
  }
  return checkShared(session, check, async req => {
    if (req.url === 'https://plc.directory/' + owner) return Response.json({
      id: owner, service: [{ id: '#atproto_pds', serviceEndpoint: fault === 'host' ? 'https://other.example' : base }],
      verificationMethod: [signer, kem].map((k, i) => ({ id: i ? '#atproto_kem' : '#atproto',
        controller: owner, publicKeyMultibase: k.did().slice(8) }))
    })
    if (req.url === base + '/xrpc/com.atproto.space.authorizeSpaceSync') {
      const body = await req.json()
      holder = body.credentialKey
      assert.equal(body.space, space)
      assert.equal(body.delegationToken, 'fixture')
      return Response.json({ credential: await createSpaceCredential({ iss: owner, sub: space,
        keyId: fault === 'holder' ? kem.did() : body.credentialKey, keypair: signer }) })
    }
    assert.equal(req.url, base + check.target.path)
    await verifyCredentialSig(Object.fromEntries(req.headers), holder)
    const mac = parseMacRequest(req.headers.get('accept-signature'), RECORD_MAC_PROFILE)
    const { headers } = createRecordMacHeaders(uri, cid, { ...mac, sharedSecret: decapsulate(kem, mac.keyShare) })
    return Response.json({ uri, cid, value: fault === 'body' ? { ...value, text: 'wrong' } : value },
      { headers: fault === 'mac' ? {} : headers })
  })
}

test('one co-hosted authority record with a fresh credential and verified MAC', async () => {
  assert.ok(check.scope.endsWith('&action=read'))
  assert.equal(await run(), 1)
  assert.throws(() => sharedPlan({ ...input, records: [{ uri: uri.replace('/' + owner + '/social.crate.experimental.document/', '/' + did + '/social.crate.experimental.document/'), cid }] }))
})
for (const fault of ['scope', 'host', 'holder', 'body', 'mac']) {
  test('reject wrong ' + fault, async () => assert.rejects(run(fault)))
}

// Disposable test client. Only the fixture creates the grant. Never accept a remote URL.
import assert from 'node:assert/strict'
import { createHash, createPrivateKey, randomUUID, sign } from 'node:crypto'
import { text } from 'node:stream/consumers'
import { Client } from '@modelcontextprotocol/sdk/client/index.js'
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js'
import {
  discoverOAuthProtectedResourceMetadata,
  discoverAuthorizationServerMetadata,
} from '@modelcontextprotocol/sdk/client/auth.js'

const { base, access, jwk } = JSON.parse(await text(process.stdin))
assert.match(base, /^http:\/\/127\.0\.0\.1:\d+$/)
const endpoint = new URL('/mcp', base)

const local = (url, init) => {
  assert.equal(new URL(url).origin, base)
  return fetch(url, { ...init, redirect: 'error' })
}
const probe = await local(endpoint, {
  method: 'POST', headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ jsonrpc: '2.0', method: 'initialize', id: 1 }),
})
assert.equal(probe.status, 401)
const challenge = probe.headers.get('www-authenticate')
const match = /^DPoP resource_metadata="([^"]+)", scope="atproto"$/.exec(challenge)
assert.ok(match)
const metadata = new URL(match[1])
assert.equal(metadata.href, base + '/.well-known/oauth-protected-resource/mcp')
const resource = await discoverOAuthProtectedResourceMetadata(endpoint, { resourceMetadataUrl: metadata }, local)
assert.equal(resource.resource, endpoint.href)
assert.deepEqual(resource.authorization_servers, [base])
const issuer = await discoverAuthorizationServerMetadata(new URL(resource.authorization_servers[0]), { fetchFn: local })
assert.equal(issuer.issuer, base)
assert.ok(issuer.code_challenge_methods_supported.includes('S256'))

const key = createPrivateKey({ key: jwk, format: 'jwk' })
const { kty, crv, x, y } = jwk
const encode = obj => Buffer.from(JSON.stringify(obj)).toString('base64url')
const header = encode({ alg: 'ES256', typ: 'dpop+jwt', jwk: { kty, crv, x, y } })
const ath = createHash('sha256').update(access).digest('base64url')
let nonce
async function proofFetch(url, init) {
  assert.equal(new URL(url).href, endpoint.href)
  for (let attempt = 0; attempt < 2; attempt++) {
    const claims = { jti: randomUUID(), iat: Math.floor(Date.now() / 1000), htm: init.method, htu: endpoint.href, ath, nonce }
    const input = header + '.' + encode(claims)
    const signature = sign('sha256', Buffer.from(input), { key, dsaEncoding: 'ieee-p1363' })
    const headers = new Headers(init.headers)
    headers.set('Authorization', 'DPoP ' + access)
    headers.set('DPoP', input + '.' + signature.toString('base64url'))
    const res = await local(url, { ...init, headers })
    nonce = res.headers.get('dpop-nonce') ?? nonce
    if (attempt || res.status !== 401 || !nonce || (await res.clone().json()).error !== 'use_dpop_nonce') return res
    await res.body?.cancel()
  }
}
const client = new Client({ name: 'otto-fixture', version: '1.0.0' })
try {
  await client.connect(new StreamableHTTPClientTransport(endpoint, { fetch: proofFetch }))
  const { tools } = await client.listTools()
  assert.deepEqual(tools.map(t => t.name).sort(), ['create_record', 'get_record'])
  const result = await client.callTool({ name: 'get_record', arguments: { collection: 'app.bsky.feed.post', rkey: '3jzfcijpj2z2a' } })
  assert.equal(result.structuredContent.value.text, 'SDK fixture')
} finally {
  await client.close()
}

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { Client } from '@modelcontextprotocol/sdk/client/index.js'
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js'
import { signupTool } from './signup-tool.mjs'

const owner = 'did:plc:aaaaaaaaaaaaaaaaaaaaaaaa'
const base = 'https://pds.example'
const config = { base, owner, suffix: '.example.test' }
const name = 'prepare_agent_signup'
const handle = 'atlas.example.test'
const method = 'com.atproto.temp.checkHandleAvailability'

async function fixture(t, fault) {
  const paths = []
  const server = signupTool(config, async request => {
    const url = new URL(request.url)
    assert.equal(url.origin, base)
    assert.equal(request.method, 'GET')
    assert.equal(request.redirect, 'error')
    assert.equal(request.headers.has('authorization'), false)
    paths.push(url.pathname)
    if (url.pathname === '/xrpc/com.atproto.server.describeServer')
      return Response.json({ did: 'did:web:pds.example', inviteCodeRequired: true,
        availableUserDomains: fault === 'suffix' ? [] : [config.suffix] })
    if (url.pathname === '/.well-known/oauth-authorization-server')
      return Response.json({ issuer: fault === 'issuer' ? 'https://wrong.example' : base })
    assert.equal(url.pathname, '/xrpc/' + method)
    assert.equal(url.search, '?handle=' + handle)
    if (fault === 'failure') throw Error('private error')
    return Response.json({ handle: fault === 'handle' ? 'other' : handle,
      result: { $type: method + (fault === 'taken' ? '#resultUnavailable' : '#resultAvailable') } })
  })
  const client = new Client({ name: 'fixture', version: '1' })
  const [local, remote] = InMemoryTransport.createLinkedPair()
  await server.connect(remote)
  await client.connect(local)
  t.after(() => client.close())
  return { paths, client, call: args => client.callTool({ name, arguments: args }) }
}

test('discovery is offline and only the operator controls owner and destination', async t => {
  const { paths, client, call } = await fixture(t)
  assert.deepEqual((await client.listTools()).tools.map(x => x.name), [name])
  for (const args of [{}, { prefix: 'a.b' }, { prefix: 'bad&owner=x' }, { prefix: 'ab' }, { prefix: 'a'.repeat(19) },
    { prefix: 'atlas', owner }, { prefix: 'atlas', returnPort: 123 }, { prefix: 'atlas', password: 'fixture' }])
    assert.equal((await call(args)).isError, true)
  assert.equal(paths.length, 0)
  const result = await call({ prefix: 'atlas' })
  assert.equal(result.isError, false)
  assert.equal(paths.length, 3)
  const url = new URL(result.content[0].text.split(' ').at(-1))
  assert.equal(url.origin + url.pathname, base + '/account/agents/signup')
  assert.deepEqual([...url.searchParams], [['owner', owner], ['handle', handle]])
})

test('reject invalid operator settings', () => {
  for (const override of [{ base: 'http://pds.example' }, { base: base + '/extra' },
    { owner: 'someone' }, { suffix: '.example.test?state=x' }])
    assert.throws(() => signupTool({ ...config, ...override }))
})

for (const fault of ['suffix', 'issuer', 'failure', 'handle', 'taken']) {
  test('no link on ' + fault, async t => {
    const { paths, call } = await fixture(t, fault)
    const result = await call({ prefix: 'atlas' })
    assert.equal(result.isError, true)
    assert.doesNotMatch(result.content[0].text, /https:|private error/)
    assert.equal(paths.length, ['suffix', 'issuer'].includes(fault) ? 2 : 3)
  })
}

import test from 'node:test'
import assert from 'node:assert/strict'
import { Client } from '@modelcontextprotocol/sdk/client/index.js'
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js'
import { loopback } from './login.mjs'
import { pairPlan, connectVault } from './vault-card.mjs'
import { pairServer, displayPair, checkPorts } from './vault-pair.mjs'

const did = letter => 'did:plc:' + letter.repeat(24)
function card(reader, skey, pages = 'whole') {
  const owner = did('c'), port = reader === 'a' ? 41411 : 41412
  const scope = 'atproto space:ink.fieldnotes.vault?authority=' + owner + '&skey=' + skey + '&action=read'
  const ref = 'a'.repeat(32)
  return {
    mode: 'pair-v2', build: 'page', ownerApproved: true, auditApproved: true, enabled: true,
    existingGrants: 'checked', storedLogsChecked: true, agent: did(reader), owner, scope, skey, pages,
    issuer: 'https://pds.example', port, expires: Math.floor(Date.now()/1000) + 600,
    clientId: loopback('http://127.0.0.1:' + port + '/callback', () => {}, scope).clientMetadata.client_id,
    trial: ref, agentRef: ref, clientRef: ref, vaultRef: ref, grantRef: ref,
  }
}

test('explicit policy, short lifetime, exact client and trusted display', () => {
  const c = card('a', 'x', ['first', 'second'])
  const jkt = 'Z'.repeat(43)
  const text = displayPair(c, jkt)
  for (const field of [c.owner, c.agent, c.clientId, 'first, second', 'skey: x', 'General', 'Other agents'])
    assert.ok(text.includes(field))
  assert.ok(text.replaceAll(' ', '').includes(jkt))
  for (const pages of [null, undefined, [], ['a','a'], Array.from('abcdefg'), ['*'], ['../x'], [1]])
    assert.throws(() => pairPlan({ ...c, pages }))
  for (const diff of [{expires: 1}, {expires: c.expires + 14*86400}, {port: 52843},
      {clientId: card('b','x').clientId}, {skey:'y'}, {scope:c.scope+' extra'}, {mode:'pilot'}])
    assert.throws(() => pairPlan({ ...c, ...diff }))
  assert.throws(() => displayPair(c, jkt + '\n'))
})

const call = (client, args = { rkey: 'common' }, name = 'read_page') => client.callTool({name, arguments: args})
async function fixture(t, c) {
  const abort = new AbortController()
  const state = { count: 0 }
  const log = { record: async () => { if (state.auditDown) throw Error('sensitive') } }
  const session = {
    getTokenInfo: async () => ({ iss:c.issuer, aud:c.issuer, sub:c.agent, scope:c.scope,
      expired:false, expiresAt:new Date(Date.now()+60000) }),
    async fetchHandler(path, options) {
      assert.equal(path,'/mcp')
      const {id, method, params} = JSON.parse(options.body)
      let result
      if (method === 'initialize') result = { protocolVersion:'2025-11-25', capabilities:{tools:{}} }
      else if (method === 'notifications/initialized') return new Response(null,{status:202})
      else if (method === 'tools/list') result = {tools:pairPlan(c).names.map(name=>({name}))}
      else {
        state.count++
        await state.wait
        if (state.denied) return new Response('sensitive',{status:403})
        const data = { authority:c.owner, skey:state.swap ?? c.skey, rkey:params.arguments.rkey,
          incomplete:false, blocks:[], title:c.agent + '/' + c.skey }
        result = { content:[{type:'text',text:JSON.stringify(data)}] }
      }
      return Response.json({jsonrpc:'2.0', id, result},{headers:{'cache-control':'private, no-store'}})
    },
  }
  const read = await connectVault(pairPlan(c),session,log)
  const server = pairServer(c,read,log,abort.signal)
  const client = new Client({ name:'test', version:'1' })
  const [left,right] = InMemoryTransport.createLinkedPair()
  await server.connect(left)
  await client.connect(right)
  t.after(()=>client.close())
  return {client, state, abort}
}

test('two readers, two vaults, same page key: independent reads, withdrawal and errors', async t => {
  const cards = [card('a','x'),card('a','y'),card('b','x')]
  const all = await Promise.all(cards.map(c=>fixture(t,c)))
  const results = await Promise.all(all.map(f=>call(f.client)))
  assert.deepEqual(results.map(r=>JSON.parse(r.content[0].text).title),cards.map(c=>c.agent+'/'+c.skey))
  const [ax,ay,bx] = all
  ax.state.denied = true
  assert.equal((await call(ax.client)).isError,true)
  ay.state.swap = 'x'
  assert.equal((await call(ay.client)).isError,true)
  ay.state.swap = undefined
  assert.ok(!(await call(ay.client)).isError)
  assert.ok(!(await call(bx.client)).isError)
  ax.state.auditDown = true
  const failure = await call(ax.client)
  assert.ok(failure.isError && !JSON.stringify(failure).includes('sensitive'))
  assert.equal(ax.state.count,2)
})

test('no selector overrides, writes, metadata on pinned client or release after shutdown', async t => {
  const {client,state,abort} = await fixture(t,card('a','x',['common']))
  assert.deepEqual((await client.listTools()).tools.map(x=>x.name),['read_page'])
  for (const args of [{rkey:'other'},{rkey:'common',skey:'y'},{agent:'b'},{}])
    assert.equal((await call(client,args)).isError,true)
  for (const name of ['write_page','list_pages','list_vaults','get_record'])
    assert.equal((await call(client,{},name)).isError,true)
  assert.equal(state.count,0)
  let release
  state.wait = new Promise(resolve=>{release=resolve})
  const pending = call(client)
  await new Promise(resolve=>setImmediate(resolve))
  assert.equal(state.count,1)
  assert.equal((await call(client)).isError,true)
  abort.abort()
  release()
  assert.equal((await pending).isError,true)
  assert.deepEqual((await client.listTools()).tools,[])
})

test('one distinct fixed port per reader, with multiple vaults per reader', () => {
  const a = card('a','x'), b = card('b','x')
  checkPorts(card('a','y'), [a,b])
  for (const rows of [[], [b], [a,a], [a,{...b,port:a.port}], [{...a,port:b.port}]])
    assert.throws(()=>checkPorts(a, rows))
})

import { ownerPins, pageHash } from './vault-snapshot.mjs'

test('owner projection resolves moved and deleted blocks before filtering and preserves missing text', () => {
  const source = {repo:did('a'),cid:'b'+'a'.repeat(58)}
  const v = {clock:1,updatedAt:'2026-12-20T00:00:00Z',pos:'A'}
  const block = (rkey, fields = {}, repo = source.repo) => ({...source,repo,rkey,
    value:{...v,$type:'ink.fieldnotes.block',kind:'text',page:'p',...fields}})
  const vault = {authority:did('c'),skey:'x',complete:true,records:[
    {...source,rkey:'p',value:{...v,$type:'ink.fieldnotes.page',title:'owner-only'}},
    block('moved',{text:'old'}),block('moved',{page:'other'},did('b')),
    block('removed'),block('removed',{deleted:true,clock:2},did('b')),
    block('blank',{text:'',pos:'B'}),block('missing'),
  ]}
  const expected = pageHash({authority:vault.authority,skey:'x',rkey:'p',source,title:'owner-only',
    incomplete:false,blocks:[
      {source,rkey:'missing',kind:'text',indent:0,textMissing:true},
      {source,rkey:'blank',kind:'text',indent:0,text:''},
    ]})
  assert.deepEqual(ownerPins(vault,['p']),[{rkey:'p',expected}])
  assert.throws(()=>ownerPins({...vault,complete:false},['p']))
  assert.throws(()=>ownerPins(vault,['unknown']))
  assert.throws(()=>ownerPins({...vault,records:vault.records.concat(vault.records)},['p']))
})

test('realistic pinned client display stays ASCII and never incorporates presentation labels', () => {
  const keys = ['day-2026-12-20', 'abc2345defghi', 'topic_3', 'one', 'two', 'three']
  const c = card('a', 'project-notes_2026', keys)
  const jkt = 'aA0_-Zz9'.repeat(5) + 'b-Q'
  const text = displayPair({ ...c, name: 'Résumé', vaultName: '調査', handle: 'override.example' }, jkt)
  assert.doesNotMatch(text, /[^\x20-\x7e\n]|override\.example/)
  assert.equal(text, displayPair(c, jkt))
  assert.ok(text.includes(c.clientId))
  assert.ok(text.includes(keys.join(', ')))
  assert.ok(text.includes('aA0_ -Zz9 '.repeat(5) + 'b-Q'))
  assert.ok(Buffer.byteLength(text) <= 16384)
  assert.throws(() => displayPair({ ...c, skey: 'résumé' }, jkt))
})

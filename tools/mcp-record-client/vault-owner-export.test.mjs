import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, readdir, readFile, stat, rm, realpath } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { P256Keypair } from '@atproto/crypto'
import { cidForLex } from '@atproto/lex-cbor'
import { createSpaceCredential, LtHash, verifyCredentialSig } from '@atproto/space'
import { exportPins, ownerPlan, refusalCode } from './vault-owner-export.mjs'
import { ownerSource } from './shared-check.mjs'
import { savePins } from './vault-owner-review.mjs'
import { pageHash } from './vault-snapshot.mjs'

const did = x => 'did:plc:' + x.repeat(24)
const owner = did('a'), agent = did('b'), base = 'https://pds.example'
const c = {owner, agent, roster:[agent], skey:'one', selected:['p']}
const {space, scope} = ownerPlan(c)
const marker = 'private 🐋'
const common = {clock:1,pos:'A',updatedAt:'2026-12-20T00:00:00Z'}
const revision = n => '3aaaaaaaaaaa'+n
const page = 'ink.fieldnotes.page', block = 'ink.fieldnotes.block'
async function row(collection, rkey, fields) {
  const value = { ...common, $type:collection, ...fields }
  return { collection, rkey, value, cid:String(await cidForLex(value)) }
}
const p = await row(page,'p',{title:marker})
const b = await row(block,'b',{page:'p',kind:'text',text:marker})
const other = await row(block,'c',{page:'other',kind:'text',text:'hidden'})
const chat = await row('ink.fieldnotes.message','m',{text:'unrelated'})
function writer(repo, rows, i) {
  const hash = new LtHash()
  for (const r of rows) hash.add(r.collection+'/'+r.rkey+'/'+r.cid)
  return {repo,$type:'com.atproto.space.defs#repoWrite',repoRev:revision(i),spaceRev:revision(i),
    data:{$bytes:Buffer.from(hash.digest()).toString('base64').replace(/=+$/,'')}}
}
function fake(fault) {
  let round = 0
  const members = [{did:agent,read:true,write:true}]
  const writers = [writer(owner,[p,chat],2),writer(agent,[other,b],3)]
  const source = {
    spaceRev:revision(3),
    policy() {
      round++
      return {space,policy:{$type:'com.atproto.memberspace.policy',publicRead:fault==='public',publicWrite:fault==='publicWrite'}}
    },
    members({cursor}) {
      if (cursor) return {members:[]}
      const m = structuredClone(members)
      if (fault==='outside') m[0].did=did('x')
      if (fault==='member' && round===2) m[0].write=false
      if (fault==='changed' && round===2) m.unshift({did:owner,read:true,write:true})
      return {members:m,cursor:agent}
    },
    writers({cursor}) {
      const i = cursor ? (cursor===revision(2) ? 1 : 2) : 0
      if (i===2 || (i && fault==='missing')) return {repos:[]}
      const w = structuredClone(writers[i])
      if (fault==='rev' && round===2 && i) w.spaceRev=revision(4)
      if (fault==='removed' && i) w.$type='com.atproto.space.defs#repoRemoved'
      if (fault==='duplicate' && i) w.repo=owner
      return {repos:[w],cursor:w.spaceRev}
    },
    records({repo,collection,cursor,excludeValues}) {
      if (fault==='offline' && repo===agent) throw Error(marker)
      if (collection && ![page,block].includes(collection)) throw Error(marker)
      let rows = repo===owner ? [p,chat] : [other,b]
      if (collection) rows=rows.filter(r => r.collection===collection)
      if (fault==='index' && excludeValues && repo===owner) rows=[p]
      if (fault==='truncated' && collection===block) rows=rows.slice(0,1)
      const r = structuredClone(rows[cursor && fault!=='loop' ? 1 : 0])
      if (!r) return {records:[]}
      if (excludeValues) delete r.value
      else if (fault==='tamper') r.value.title='changed'
      return { records:[r], ...(rows.length===2 && (!cursor || fault==='loop') ?
        {cursor:space+'/'+repo+'/'+r.collection+'/'+r.rkey} : {}) }
    }
  }
  return source
}

test('two writers, paginated manifests and values, CID and independent owner-only projection', async t => {
  const result=await exportPins(c,fake())
  assert.deepEqual(result,{spaceRevBefore:revision(3),spaceRevAfter:revision(3),pages:[{rkey:'p',
    expected:pageHash({authority:owner,skey:'one',rkey:'p',title:marker,source:{repo:owner,cid:p.cid},
      incomplete:false,blocks:[{rkey:'b',source:{repo:agent,cid:b.cid},kind:'text',indent:0,text:marker}]})}]})
  const dir=await realpath(await mkdtemp(join(tmpdir(),'synthetic-owner-')))
  t.after(()=>rm(dir,{recursive:true,force:true}))
  await savePins(dir,result)
  const path=join(dir,'owner-pins.json')
  assert.equal((await stat(path)).mode & 0o777,0o600)
  assert.deepEqual(JSON.parse(await readFile(path,'utf8')),result)
  assert.deepEqual(await readdir(dir), ['owner-pins.json'])
  await assert.rejects(savePins(dir, {pages:[]}), {code:'EEXIST'})
  assert.deepEqual(await readdir(dir), ['owner-pins.json'])
  assert.deepEqual(JSON.parse(await readFile(path,'utf8')), result)
})

test('failed serialization leaves neither a partial target nor a temporary file', async t => {
  const dir = await realpath(await mkdtemp(join(tmpdir(), 'synthetic-owner-')))
  t.after(() => rm(dir, {recursive:true, force:true}))
  await assert.rejects(savePins(dir, {invalid:1n}), TypeError)
  assert.deepEqual(await readdir(dir), [])
})
for (const [fault, expected] of Object.entries({
  missing:'writers', offline:'records', rev:'changed', changed:'changed', member:'writers',
  outside:'membership', public:'policy', publicWrite:'policy', duplicate:'writers',
  removed:'writers', loop:'records', index:'records', truncated:'records', tamper:'records',
})) {
  test('stop with no partial pins: '+fault, async()=>{
    await assert.rejects(exportPins(c,fake(fault)), error =>
      error.message === 'Owner snapshot refused' && refusalCode(error) === expected)
  })
}
test('untrusted SDK errors never provide a terminal category', async () => {
  assert.equal(refusalCode(Object.assign(Error(marker), {code:marker})), 'grant')
  await assert.rejects(exportPins({...c,owner:agent},fake()), e => refusalCode(e) === 'grant')
})
test('missing or duplicate selections never produce partial results',async()=>{
  for(const selected of [['p','absent'],['p','p'],[],Array(7).fill('p')])
    await assert.rejects(exportPins({...c,selected},fake()),{message:'Owner snapshot refused'})
})
test('synthetic owner session and signed per-writer requests only',async()=>{
  const signer=await P256Keypair.create()
  const fixture=fake()
  let keyId
  const session={getTokenInfo:()=>({sub:owner,iss:base,aud:base,scope}),fetchHandler(path){
    const u=new URL(path,base)
    assert.equal(u.searchParams.get('space'),space)
    if(u.pathname.endsWith('.getDelegationToken')) return Response.json({token:'synthetic'})
    if(u.pathname.endsWith('.getSpace')) return Response.json(fixture.policy())
    assert.ok(u.pathname.endsWith('.listMembers'))
    return Response.json(fixture.members(Object.fromEntries(u.searchParams)))
  }}
  const api=await ownerSource(session,{base,did:owner,owner,space,scope},async req=>{
    if(req.url==='https://plc.directory/'+owner) return Response.json({
      id:owner,service:[{id:'#atproto_pds',serviceEndpoint:base}],
      verificationMethod:[{id:'#atproto',controller:owner,publicKeyMultibase:signer.did().slice(8)}]})
    const u=new URL(req.url)
    assert.equal(u.origin,base)
    if(u.pathname.endsWith('.authorizeSpaceSync')){
      keyId=(await req.json()).credentialKey
      return Response.json({spaceRev:fixture.spaceRev,credential:await createSpaceCredential({iss:owner,sub:space,keyId,keypair:signer})})
    }
    await verifyCredentialSig(Object.fromEntries(req.headers),keyId)
    const q=Object.fromEntries(u.searchParams)
    if(u.pathname.endsWith('.listWriters')) return Response.json(fixture.writers(q))
    assert.ok(u.pathname.endsWith('.listRecords'))
    return Response.json(fixture.records(q))
  })
  assert.deepEqual(await exportPins(c,api),await exportPins(c,fake()))
})

test('both inventories drain 128 roster members plus the owner in bounded pages', async () => {
  const alphabet = 'abcdefghijklmnopqrstuvwxyz234567'
  const roster = [agent, ...Array.from({length:127}, (_, i) =>
    'did:plc:' + 'c'.repeat(22) + alphabet[i >> 5] + alphabet[i % 32])]
  const members = [owner, ...roster].sort().map(did => ({did, read:true, write:did === agent}))
  const api = fake()
  const sizes = []
  api.members = ({cursor, limit}) => {
    assert.equal(limit, 32)
    const start = cursor ? members.findIndex(m => m.did === cursor) + 1 : 0
    const rows = members.slice(start, start + limit)
    sizes.push(rows.length)
    return rows.length ? {members:rows, cursor:rows.at(-1).did} : {members:[]}
  }
  assert.deepEqual(await exportPins({...c, roster}, api), await exportPins(c, fake()))
  const scan = [32,32,32,32,1,0]
  assert.deepEqual(sizes, [...scan, ...scan])
})

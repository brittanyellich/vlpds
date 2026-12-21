import assert from 'node:assert/strict'
import { test } from 'node:test'
import { review, decide, groupedFingerprint } from '../src/lib/vaultApproval.ts'
Object.defineProperty(globalThis, 'location', {value:{protocol:'https:'},configurable:true})
const owner = {did:'did:plc:owner', accessJwt:'fixture'}
const pin = {jkt:'a'.repeat(43),expires:1800000000}
const terms = {...pin,agent:'did:plc:reader',owner:owner.did,client:'http://localhost',skey:'vault',action:'read'}
const data = {terms,csrf:'b'.repeat(43),access:'Whole vault including channels and messages.'}
const signal = new AbortController().signal

test('review before decision, same-origin only, separate credential-free revoke', async t => {
  const calls: Record<string,unknown>[] = []
  t.mock.method(globalThis,'fetch',async (url:string,init:RequestInit)=>{
    assert.equal(url,'/account/vault-read')
    assert.equal(init.redirect,'error')
    assert.equal(init.mode,'same-origin')
    assert.equal(init.credentials,'same-origin')
    assert.equal(init.cache,'no-store')
    const body=JSON.parse(String(init.body))
    calls.push(body)
    return body.action.startsWith('review') ? Response.json(data) : new Response(null,{status:204})
  })
  const v=await review(owner,signal,pin)
  assert.equal(v.access,data.access)
  const proof={password:'synthetic',factor:'123456'}
  await assert.rejects(decide(owner,signal,v))
  await decide(owner,signal,v,proof)
  const active=await review(owner,signal)
  await assert.rejects(decide(owner,signal,active,proof))
  await decide(owner,signal,active)
  assert.deepEqual(calls,[{action:'review',...pin},{action:'approve',...pin,csrf:data.csrf,...proof},
    {action:'review-current',jkt:'',expires:0},{action:'revoke',...pin,csrf:data.csrf}])
})

test('refuse changed terms and never replay a rejected password', async t => {
  let calls=0
  t.mock.method(globalThis,'fetch',async ()=>{
    calls++
    return new Response('sensitive',{status:403})
  })
  await assert.rejects(decide(owner,signal,{...data,current:false},{password:'x',factor:'123'}),{message:'Vault review unavailable'})
  assert.equal(calls,1)
  t.mock.restoreAll()
  for (const change of [{owner:'other'},{agent:owner.did},{jkt:'z'.repeat(43)},{action:'write'},{expires:1}]) {
    t.mock.method(globalThis,'fetch',async ()=>Response.json({...data,terms:{...terms,...change}}))
    await assert.rejects(review(owner,signal,pin))
    t.mock.restoreAll()
  }
})

test('fingerprint grouping preserves case, punctuation and the final three characters', () => {
  const raw = 'aA0_-Zz9'.repeat(5) + 'b-Q'
  const display = groupedFingerprint(raw)
  assert.equal(display, 'aA0_ -Zz9 '.repeat(5) + 'b-Q')
  assert.equal(display.replaceAll(' ', ''), raw)
  assert.throws(() => groupedFingerprint(display))
  assert.throws(() => groupedFingerprint(raw.slice(1)))
})

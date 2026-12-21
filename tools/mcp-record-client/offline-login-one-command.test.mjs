import test from 'node:test'
import assert from 'node:assert/strict'
import {PassThrough} from 'node:stream'
import {readFile} from 'node:fs/promises'
import {fixture} from './test/offline-login/fixture.mjs'
import {simulate,rehearse,readWord,controlling,budget} from './test/offline-login/one-command.mjs'

const fake=()=>Object.assign(new PassThrough(),{isTTY:true,setRawMode(value){this.isRaw=value}})
const type=(stream,text)=>{for(const ch of text)stream.write(ch)}
const yes=async()=>true
test('no paths or vault key typed, expiry after decisions, reviewed closure and no content',async t=>{
  const f=await fixture(t,'read_page','',true)
  const words=[],display=[]
  let start
  const ask=async(prompt,word,options)=>{
    words.push(word)
    if(word==='LOGIN-ONLY') start=Math.floor(Date.now()/1000)
    const tty=fake()
    return readWord(tty,word,instruction=>{
      const challenge=instruction.split(' ')[1]
      assert.match(challenge,new RegExp('^'+word+'-[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{3}$'))
      assert.doesNotMatch(instruction,/K9W2/)
      if(word==='CHECKED')assert.doesNotMatch(display.join(''),/K9W2/)
      type(tty,challenge+(word==='CHECKED'?'-K9W2':'')+'\r')
    },options)
  }
  assert.equal(await simulate(f,x=>display.push(x),ask),true)
  assert.deepEqual(words,['CHECKED','RISKS','LOGIN-ONLY','APPROVED','WITHDRAWN'])
  assert.deepEqual(f.state.events,['initialize','notifications/initialized','tools/list','withdraw','tools/list','refresh','revoke'])
  assert.equal(f.state.reads,0)
  assert.equal(f.state.refreshes,1)
  assert.equal(f.state.revokes,1)
  const a=f.state.attestation
  assert.equal(a.storedRedactionVerified,false)
  assert.equal(a.fullTrial,false)
  assert.ok(a.expires>=start+300 && a.expires<=Math.floor(Date.now()/1000)+300)
  assert.match(display[1],/end of your vault's address in Spaces/)
  assert.match(display[2],/JKT: (?:[\w-]{4} ){10}[\w-]{3}\n/)
  assert.ok(display[2].includes(new Date(a.expires*1000).toISOString()))
  assert.match(display[2],/example-login-check/)
  assert.ok(display[3].includes(f.card.clientId))
  assert.doesNotMatch(display.join(''),/private-canary|refresh-private/)
  await assert.rejects(simulate(f,()=>{},yes))
})
for(const field of ['inventory','skey','agent','owner','issuer','clientId','scope','port']){
  test('reject '+field+' drift before display, file or PAR',async t=>{
    const f=await fixture(t,'read_page','',true)
    const shown=[]
    if(field!=='inventory')f.card[field]='synthetic-invalid'
    await assert.rejects(simulate(f,x=>shown.push(x),yes,field==='inventory'?Buffer.from('[]'):undefined))
    assert.deepEqual(shown,[])
    assert.equal(f.state.count,0)
    await assert.rejects(readFile(f.file),{code:'ENOENT'})
  })
}
for(const stop of ['CHECKED','RISKS','LOGIN-ONLY','APPROVED','WITHDRAWN']){
  test('stop at '+stop+' fails closed',async t=>{
    const f=await fixture(t,'read_page','',true)
    const shown=[]
    await assert.rejects(simulate(f,x=>shown.push(x),async(_,word)=>word!==stop))
    assert.equal(f.state.reads,0)
    if(stop==='WITHDRAWN'){
      assert.equal(f.state.revokes,1)
      assert.equal(f.state.refreshes,0)
      assert.match(shown.at(-1),/Connected apps/)
    }else if(stop==='APPROVED'){
      assert.equal(f.state.par,undefined)
      assert.deepEqual(f.state.events,[])
      assert.equal(f.state.revokes,0)
      assert.equal(f.state.refreshes,0)
      assert.match(shown.at(-1),/Connected apps/)
    }else assert.equal(f.state.count,0)
  })
}
test('queued early bytes fail before a challenge is displayed',async()=>{
  const tty=fake()
  let shown=false
  const result=readWord(tty,'CHECKED',()=>{shown=true},{tail:'K9W2'})
  setImmediate(()=>type(tty,'CHECKED\r'))
  await assert.rejects(result,/^Error: Stopped$/)
  assert.equal(shown,false)
  assert.equal(tty.isRaw,false)
})
test('stale queued answers and post-answer bytes cannot satisfy another prompt',async()=>{
  const tty=fake()
  tty.write('early')
  await readWord(tty,'RISKS',line=>{
    type(tty,line.split(' ')[1]+'\r')
    tty.write('LOGIN-ONLY\r')
  })
  await assert.rejects(readWord(tty,'LOGIN-ONLY',()=>type(tty,'LOGIN-ONLY\r')),/^Error: Stopped$/)
  assert.equal(tty.isRaw,false)
})
test('coalesced bytes, paste and unexpected bytes stop silently',async()=>{
  for(const input of ['1\r','synthetic-canary','\x03','\x1b']){
    const tty=fake()
    await assert.rejects(readWord(tty,'RISKS',()=>tty.write(input)),/^Error: Stopped$/)
    assert.equal(tty.isRaw,false)
  }
})
test('wrong address suffix blocks all key disclosure and discovery',async t=>{
  const f=await fixture(t,'read_page','',true)
  const shown=[]
  await assert.rejects(simulate(f,line=>shown.push(line),(message,word,options)=>{
    const tty=fake()
    return readWord(tty,word,line=>type(tty,line.split(' ')[1]+'-K9W3\r'),options)
  }))
  assert.doesNotMatch(shown.join(''),/K9W2|client_id|localhost/)
  assert.equal(f.state.count,0)
  await assert.rejects(readFile(f.file),{code:'ENOENT'})
})
test('address check gets 90s, other preflight gets 30s, owner checkpoints share the same absolute expiry',()=>{
  assert.equal(budget('CHECKED'),90000)
  for(const word of ['RISKS','LOGIN-ONLY'])assert.equal(budget(word),30000)
  for(const word of ['APPROVED','WITHDRAWN']){
    assert.equal(budget(word,400,150000),250000)
    assert.equal(budget(word,400,399999),1)
    assert.throws(()=>budget(word,400,400000))
    assert.throws(()=>budget(word,undefined))
  }
})
test('expiration during drain stops before showing a challenge',async t=>{
  t.mock.timers.enable({apis:['Date','setTimeout'],now:399900})
  const tty=fake()
  let shown=false
  const result=readWord(tty,'WITHDRAWN',()=>{shown=true},{expires:400})
  t.mock.timers.tick(250)
  await assert.rejects(result)
  assert.equal(shown,false)
  assert.equal(tty.isRaw,false)
})
test('foreground controlling device required',()=>{
  const dev=rdev=>({rdev,isCharacterDevice:()=>true})
  controlling('ttys001 S+',()=>[dev(1),dev(1),dev(1)])
  for(const status of ['?? S+','ttys001 S','../x +'])assert.throws(()=>controlling(status,()=>[]))
  assert.throws(()=>controlling('ttys001 S+',()=>[dev(2),dev(1),dev(1)]))
})
for(const fault of ['wrong reader','broad','content','challenge','bad error','revoke']){
  test('closure or login fault: '+fault,async t=>{
    const f=await fixture(t,'read_page',fault,true)
    const display=[]
    await assert.rejects(simulate(f,x=>display.push(x),yes))
    assert.equal(f.state.reads,0)
    assert.equal(f.state.revokes,1)
    assert.match(display.at(-1),/Connected apps/)
    assert.doesNotMatch(display.join(''),/private-canary|refresh-private/)
  })
}
test('approval can take 90s and withdrawal cannot outlive the original deadline',async t=>{
  t.mock.timers.enable({apis:['Date','setTimeout'],now:100000})
  const tty=fake()
  let challenge
  const approval=readWord(tty,'APPROVED',line=>{challenge=line.split(' ')[1]},{expires:400})
  t.mock.timers.tick(250)
  t.mock.timers.tick(90000)
  type(tty,challenge+'\r')
  assert.equal(await approval,true)
  const withdraw=readWord(tty,'WITHDRAWN',()=>{},{expires:400})
  t.mock.timers.tick(250)
  t.mock.timers.tick(209500)
  await assert.rejects(withdraw,/^Error: Stopped$/)
  assert.equal(tty.isRaw,false)
})
test('CHECKED allows time to consult Spaces without starting the login clock',async t=>{
  t.mock.timers.enable({apis:['Date','setTimeout'],now:100000})
  const tty=fake()
  let challenge
  const pending=readWord(tty,'CHECKED',line=>{challenge=line.split(' ')[1]},{tail:'K9W2'})
  t.mock.timers.tick(250)
  t.mock.timers.tick(89000)
  type(tty,challenge+'-K9W2\r')
  assert.equal(await pending,true)
})
for(const stop of ['CHECKED','WITHDRAWN']){
  test('fixed stop notice and safe cleanup on '+stop+' timeout',async t=>{
    const f=await fixture(t,'read_page','',true)
    const shown=[]
    const ok=await rehearse(f,line=>shown.push(line),async(_,word)=>{
      if(word===stop)throw Error('synthetic-private-cause')
      return true
    })
    assert.equal(ok,false)
    assert.equal(shown.at(stop==='WITHDRAWN'?-2:-1),'Did not match or timed out. Stopped. Do not retry.')
    assert.doesNotMatch(shown.join(''),/synthetic-private-cause/)
    if(stop==='WITHDRAWN'){
      assert.ok(shown.at(-1).endsWith('Withdraw this approval now at /account/vault-approval if still active.'))
      assert.match(shown.at(-1),/Connected apps/)
      assert.equal(f.state.revokes,1)
    }else assert.equal(f.state.count,0)
  })
}
for (const reason of ['absent','collision','wrong port']) {
  test('independent port registry fails closed: '+reason,async t=>{
    const f=await fixture(t,'read_page','',true)
    if(reason==='absent') delete f.registry
    if(reason==='collision') f.registry.push({agent:f.card.owner,port:f.card.port})
    if(reason==='wrong port') f.registry[0].port++
    const shown=[]
    assert.equal(await rehearse(f,x=>shown.push(x),yes),false)
    assert.deepEqual(shown,['Did not match or timed out. Stopped. Do not retry.'])
    assert.equal(f.state.count,0)
    await assert.rejects(readFile(f.file),{code:'ENOENT'})
  })
}
test('a missing withdrawal confirmation ends with action even after revoke failure',async t=>{
  const f=await fixture(t,'read_page','revoke',true)
  const shown=[]
  assert.equal(await rehearse(f,x=>shown.push(x),async(_,word)=>word!=='WITHDRAWN'),false)
  const lines=shown.join('\n').split('\n')
  assert.equal(lines.at(-1),'Withdraw this approval now at /account/vault-approval if still active.')
  assert.equal(lines.filter(x=>x==='Did not match or timed out. Stopped. Do not retry.').length,1)
  assert.equal(f.state.reads,0)
  assert.equal(f.state.revokes,1)
})
test('confirmed withdrawal followed by failed closure never claims success',async t=>{
  const f=await fixture(t,'read_page','bad error',true)
  const shown=[]
  assert.equal(await rehearse(f,x=>shown.push(x),yes),false)
  assert.equal(shown.at(-2),'Did not match or timed out. Stopped. Do not retry.')
  assert.match(shown.at(-1),/Connected apps/)
  assert.doesNotMatch(shown.at(-1),/Withdraw this approval now/)
  assert.equal(f.state.revokes,1)
})

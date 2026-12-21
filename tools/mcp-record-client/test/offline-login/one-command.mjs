// Synthetic rehearsal only. Not an operator tool.
// Imported solely by ../../offline-login-*.test.mjs. The simulated answers, synthetic
// inventory and test callbacks are never promoted into an operator path or used for a real login.
import { createHash, randomInt } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { attendedLogin } from '../../vault-login-attended.mjs'
import { displayPair, checkPorts } from '../../vault-pair.mjs'
import { loopback } from '../../login.mjs'

const trusted='6697b66c601667bbac81e3d819db87f579fd731b752287b039b0d27a66690da9'
const inventory=new URL('./synthetic-inventory.json',import.meta.url)
const used=new WeakSet()
function check(ok){ if(!ok) throw Error('Stopped') }

// macOS only. Refuse redirected handles, another terminal or a background group.
// Pure check over injected devices. Nothing here opens or queries a real terminal.
export function controlling(name, devices) {
  const match=/^\s*(ttys[0-9]+)\s+(\S*\+\S*)\s*$/.exec(name)
  check(match)
  const [input,output,terminal]=devices('/dev/'+match[1])
  check([input,output,terminal].every(d=>d.isCharacterDevice() && d.rdev===terminal.rdev))
}

export function budget(word,expires,now=Date.now()){
  if(word==='CHECKED') return 90000
  if(['RISKS','LOGIN-ONLY'].includes(word)) return 30000
  check(['APPROVED','WITHDRAWN'].includes(word) && Number.isSafeInteger(expires))
  const left=expires*1000-now
  check(left>0 && left<=300000)
  return left
}

// Synthetic tests inject a stream. The operator path above uses stdin only.
export async function readWord(tty,word,prompt,{expires,tail}={}) {
  check(tty.isTTY && !tty.isRaw && !tty.destroyed && !tty.readableEnded)
  check(word==='CHECKED' ? /^[A-Za-z0-9_-]{4}$/.test(tail ?? '') : tail===undefined)
  budget(word,expires)
  const drain=()=>{ tty.pause(); while(tty.read()!==null) {} }
  drain()
  tty.setRawMode(true)
  try {
    drain()
    return await new Promise((resolve,reject)=>{
      let wanted,timer,settle,deadline,early=false,pos=0
      const stop=()=>finish(false)
      function finish(ok){
        clearTimeout(timer)
        clearTimeout(settle)
        tty.pause()
        tty.off('data',onData)
        for(const event of ['error','end','close']) tty.off(event,stop)
        if(ok) resolve(true)
        else reject(Error('Stopped'))
      }
      function onData(chunk){
        if(!wanted){ early=true;return }
        if(Date.now()>=deadline || !Buffer.isBuffer(chunk) || chunk.length!==1 ||
           chunk[0]!==wanted[pos++])return stop()
        if(pos===wanted.length)finish(true)
      }
      for(const event of ['error','end','close'])tty.once(event,stop)
      tty.on('data',onData)
      settle=setTimeout(()=>{
        if(early)return stop()
        try {
          const alphabet='23456789ABCDEFGHJKMNPQRSTUVWXYZ'
          const challenge=word+'-'+Array.from({length:3},()=>alphabet[randomInt(alphabet.length)]).join('')
          const now=Date.now()
          const remaining=budget(word,expires,now)
          deadline=now+remaining
          timer=setTimeout(stop,remaining)
          wanted=Buffer.from(challenge+(tail?'-'+tail:'')+'\r')
          prompt('Type '+challenge+(tail?' followed by a hyphen and the last 4 vault-key characters from the Spaces address bar':'')+' slowly, then Return. No paste.')
        } catch { stop() }
      },250)
      tty.resume()
    })
  } finally {
    try { drain() } finally { tty.setRawMode(false) }
    drain()
  }
}

export async function rehearse(f,show,ask,bytes) {
  let cleanup
  try {
    return await simulate(f,show,ask,bytes,line=>{cleanup=line})
  } catch {
    show('Did not match or timed out. Stopped. Do not retry.')
    return false
  } finally {
    if (cleanup) show(cleanup)
  }
}

export async function simulate(f,show,ask,bytes,onCleanup=show) {
  check(!used.has(f))
  used.add(f)
  bytes ??= await readFile(inventory)
  check(Buffer.isBuffer(bytes) && createHash('sha256').update(bytes).digest('hex')===trusted)
  const entries=JSON.parse(bytes)
  check(entries.length===1)
  const [pair]=entries
  const {card,state}=f
  check(['agent','owner','issuer','skey'].every(k=>card[k]===pair[k]))
  check(Number.isInteger(card.port) && card.port>=1024 && card.port<49152)
  const scope='atproto space:ink.fieldnotes.vault?authority='+pair.owner+'&skey='+pair.skey+'&action=read'
  const client=loopback('http://127.0.0.1:'+card.port+'/callback',()=>{},scope).clientMetadata.client_id
  check(card.scope===scope && card.clientId===client)
  const registry=f.registry
  checkPorts(card,registry)
  const {expected,rkey,tool,...binding}=card
  Object.assign(state,{events:[],oldAccess:0,refreshes:0})
  const approve=async(message,word,options)=>check(await ask(message,word,options)===true)
  check(pair.skey.length>4)
  show([pair.label,pair.issuer,pair.owner,pair.agent].join('\n'))
  await approve('Check the Spaces address, expected members and protected inbox.','CHECKED',{tail:pair.skey.slice(-4)})
  show([pair.label,pair.issuer,pair.owner,pair.agent,pair.skey,client,'example-login-check',
    "Compare this vault key with the end of your vault's address in Spaces. Stop on any difference."].join('\n'))
  await approve('Whole-vault read including chat, shared Mac access. Config-only logs, no redaction proof. Receipts, lastUsed and mail only. Skip baselines and accept existing-grant risk.','RISKS')
  await approve('Login and discovery only. No tool calls. 300 seconds maximum. No retry.','LOGIN-ONLY')
  const expires=Math.floor(Date.now()/1000)+300
  const checked={...binding,mode:'pair-v2',loginOnly:true,pages:['example-login-check'],expires,
    enabled:true,ownerApproved:true,storedLogsChecked:true,auditApproved:true,existingGrants:'risk-accepted'}
  state.attestation={fullTrial:false,storedRedactionVerified:false,logging:'config-only-risk-accepted',
    existingGrants:'risk-accepted',audit:'receipts-lastUsed-email',expires}
  card.loginOnly=true // synthetic transport selects discovery-only responses
  let withdrawn=false
  try {
    return await attendedLogin(checked,registry,{openBrowser:f.open,approve:async (display,signal,jkt)=>{
      show(display)
      await approve('Compare UTC expiry, every field and all 43 JKT characters. Password and TOTP only on the PDS. Confirm after approval.','APPROVED',{expires})
      return f.confirm(jkt)
    },withdraw:async()=>{
      await approve('Record lastUsed privately. Stop if changed. Confirm after withdrawing the exact pair.','WITHDRAWN',{expires})
      withdrawn=true
      state.events.push('withdraw');state.closed=true
      return true
    }})
  } finally {
    const action=withdrawn?'Withdrawal recorded.':'Withdraw this approval now at /account/vault-approval if still active.'
    onCleanup('In both accounts’ Connected apps remove only this trial client and verify none remains:\n'+client+
      '\nRetain receipts, check alert mail, clear trial profiles and wait 10 minutes. No retry.\n'+action)
  }
}

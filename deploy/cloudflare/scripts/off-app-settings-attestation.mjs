// Library only: explicit injected GET transport; no CLI/default fetch/credential lookup.
import {createHash} from 'node:crypto';
export const APP_ATTESTATION_CATEGORIES=Object.freeze(['input','desired-settings','provider-read','deployment-identity','worker-identity','application-identity','settings-match','stability']);
const refused=()=>new Error('Application settings attestation refused');
const object=v=>v!==null&&typeof v==='object'&&!Array.isArray(v);
const keys=(v,allowed)=>object(v)&&Object.keys(v).every(k=>allowed.includes(k));
// Durable Object namespace tags are 32 hex characters; Worker version IDs remain UUIDs.
const namespaceTag=v=>typeof v==='string'&&/^[a-f0-9]{32}$/.test(v);
const uuid=v=>typeof v==='string'&&/^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(v);
const text=(v,max)=>typeof v==='string'&&v.length>0&&v.length<=max;
const canonical=v=>JSON.stringify(v,(_,value)=>object(value)?Object.fromEntries(Object.keys(value).sort().map(k=>[k,value[k]])):value);
const hash=v=>createHash('sha256').update(typeof v==='string'?v:canonical(v)).digest('hex');
const equal=(a,b)=>canonical(a)===canonical(b);
const envelope=body=>body.success===true&&(!Object.hasOwn(body,'errors')||Array.isArray(body.errors)&&body.errors.length===0);
// Match pinned Wrangler's DO-specific getApplicationSettings/hasConfigurationChanged.
export function normalizeDesiredAppSettings(desired){
 if(!keys(desired,['name','ssh','authorized_keys','observability','unsafe'])||Object.keys(desired).length===0)throw refused();
 const out={};
 if(Object.hasOwn(desired,'name')){if(!text(desired.name,128))throw refused();out.name=desired.name;}
 if(Object.hasOwn(desired,'ssh')){
  const ssh=desired.ssh;if(!keys(ssh,['enabled','port'])||typeof ssh.enabled!=='boolean'||Object.hasOwn(ssh,'port')&&(!Number.isInteger(ssh.port)||ssh.port<1||ssh.port>65535))throw refused();
  out.wrangler_ssh=structuredClone(ssh);
 }
 if(Object.hasOwn(desired,'authorized_keys')){
  const list=desired.authorized_keys;
  if(!Array.isArray(list)||list.length>16||list.some(k=>!keys(k,['name','public_key'])||!text(k.name,128)||!text(k.public_key,8192))||new Set(list.map(k=>k.name)).size!==list.length)throw refused();
  out.authorized_keys=structuredClone(list);
 }
 if(Object.hasOwn(desired,'observability')){
  const obs=desired.observability;
  if(!keys(obs,['enabled','logs'])||Object.keys(obs).length===0||Object.hasOwn(obs,'enabled')&&typeof obs.enabled!=='boolean'||Object.hasOwn(obs,'logs')&&(!keys(obs.logs,['enabled'])||typeof obs.logs.enabled!=='boolean'))throw refused();
  out.observability={logs:{enabled:obs.enabled===true||obs.logs?.enabled===true}};
 }
 if(Object.hasOwn(desired,'unsafe')){
  const unsafe=desired.unsafe,flags=unsafe?.configuration?.experimental_flags;
  if(!keys(unsafe,['configuration'])||!keys(unsafe.configuration,['experimental_flags'])||!Array.isArray(flags)||flags.length>64||flags.some(f=>!text(f,128)))throw refused();
  out.experimental_flags=[...new Set(flags)].sort();
 }
 return out;
}
export async function attestApplicationSettings({account,token,expected,desired,fetchImpl,now=()=>Math.floor(Date.now()/1000)}){
 let stage='input';const mark=s=>{if(!APP_ATTESTATION_CATEGORIES.includes(s))throw refused();stage=s;};
 const receipt={version:1,kind:'exp710-app-settings-attestation',readOnly:true,result:'refused',failedStage:stage,identityHash:null,settingsHash:null,observedAt:null,readyForStage:false};
 try{
  if(!/^[a-f0-9]{32}$/.test(account??'')||!text(token,8192)||!/^[\x21-\x7e]+$/.test(token)||typeof fetchImpl!=='function'||!keys(expected,['accountHash','worker','scriptEtag','namespaceId','applicationName'])||expected.accountHash!==hash(account)||!uuid(expected.worker)||!/^[a-f0-9]{64}$/.test(expected.scriptEtag??'')||!namespaceTag(expected.namespaceId)||expected.applicationName!=='crate-pds-pds')throw refused();
  // Snapshot trusted baseline and private desired input before the first await.
  const pins=structuredClone(expected);mark('desired-settings');const normalized=normalizeDesiredAppSettings(desired);
  if(normalized.name!==undefined&&normalized.name!==pins.applicationName)throw refused();
  const started=now();if(!Number.isSafeInteger(started)||started<0)throw refused();
  const root=`https://api.cloudflare.com/client/v4/accounts/${account}`,script=`${root}/workers/scripts/crate-pds`;
  const urls={deployment:script+'/deployments',version:script+'/versions/'+pins.worker,application:root+'/containers/applications/'+pins.namespaceId};
  let requests=0;
  async function get(url){
   mark('provider-read');const time=now();if(!Object.values(urls).includes(url)||++requests>6||!Number.isSafeInteger(time)||time<started||time-started>30)throw refused();
   const controller=new AbortController();let timer;
   try{return await Promise.race([(async()=>{
    const response=await fetchImpl(url,{method:'GET',redirect:'error',signal:controller.signal,headers:{Authorization:`Bearer ${token}`,Accept:'application/json','Accept-Encoding':'identity','Cache-Control':'no-store'}});
    if(response.status!==200||response.redirected||response.url&&response.url!==url||response.headers.get('content-type')?.split(';')[0]!=='application/json'||response.headers.has('content-encoding')&&response.headers.get('content-encoding')!=='identity')throw refused();
    const length=response.headers.get('content-length');if(length!==null&&(!/^[0-9]+$/.test(length)||Number(length)>65536))throw refused();
    const reader=response.body.getReader(),parts=[];let size=0;
    try{while(true){const part=await reader.read();if(part.done)break;size+=part.value.length;if(size>65536)throw refused();parts.push(Buffer.from(part.value));}}finally{await reader.cancel().catch(()=>{});}
    const body=JSON.parse(Buffer.concat(parts).toString('utf8'));if(!object(body))throw refused();return body;
   })(),new Promise((_,reject)=>{timer=setTimeout(()=>{controller.abort();reject(refused());},5000);})]);}finally{clearTimeout(timer);controller.abort();}
  }
  function deployment(body){mark('deployment-identity');const current=body.result?.deployments;
   if(!envelope(body)||!Array.isArray(current)||current.length===0||!Array.isArray(current[0].versions)||current[0].versions.length!==1||current[0].versions[0].version_id!==pins.worker||current[0].versions[0].percentage!==100)throw refused();return current[0];}
  function version(body){mark('worker-identity');const v=body.result,bindings=v?.resources?.bindings,containers=v?.resources?.script_runtime?.containers;
   if(!envelope(body)||v?.id!==pins.worker||v.resources?.script?.etag!==pins.scriptEtag||!Array.isArray(bindings)||bindings.length>128||new Set(bindings.map(b=>b?.name)).size!==bindings.length||!Array.isArray(containers)||containers.length!==1)throw refused();
   const target=bindings.filter(b=>b?.name==='PDS'&&b.type==='durable_object_namespace'&&b.class_name==='Pds'&&(b.script_name===undefined||b.script_name==='crate-pds'));
   if(target.length!==1||target[0].namespace_id!==pins.namespaceId||containers[0]?.class_name!=='Pds'||containers[0].name!==pins.applicationName)throw refused();return v;}
  function application(body){mark('application-identity');
   // Pinned generated client parseResponseSchemaV4 unwraps the HTTP envelope.
   const app=body.result;
   if(!envelope(body)||!object(app)||Object.hasOwn(body,'id')||app.id!==pins.namespaceId||app.durable_objects?.namespace_id!==pins.namespaceId||app.name!==pins.applicationName||app.scheduling_policy!=='durable_object')throw refused();return app;}

  const deployed=deployment(await get(urls.deployment)),worker=version(await get(urls.version)),app=application(await get(urls.application));
  mark('settings-match');const actual={};
  for(const key of Object.keys(normalized)){
   const value=key==='name'?app.name:key==='observability'?app.observability:app.configuration?.[key];
   if(value===undefined)throw refused();
   if(key==='experimental_flags'){if(!Array.isArray(value)||value.some(f=>!text(f,128)))throw refused();actual[key]=[...new Set(value)].sort();}
   else actual[key]=value;
  }
  if(!equal(normalized,actual))throw refused();
  const again=application(await get(urls.application)),workerAgain=version(await get(urls.version)),deployedAgain=deployment(await get(urls.deployment));mark('stability');
  const ended=now();if(!Number.isSafeInteger(ended)||ended<started||ended-started>30||!equal(app,again)||!equal(worker,workerAgain)||!equal(deployed,deployedAgain))throw refused();
  Object.assign(receipt,{result:'matched',failedStage:null,identityHash:hash(pins),settingsHash:hash(actual),observedAt:ended});
 }catch{receipt.failedStage=stage;}
 return receipt;
}

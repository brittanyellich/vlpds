// Manual read-only workflow adapter. No provider mutation or credential lookup.
import {createHash} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {isAbsolute,join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {effectiveOffConfig} from './off-config-gates.mjs';
import {KNOWN_CONTAINER_SETTINGS} from './off-config-shape.mjs';
import {attestApplicationSettings,normalizeDesiredAppSettings,APP_ATTESTATION_CATEGORIES} from './off-app-settings-attestation.mjs';
export const APP_BASELINE=Object.freeze({accountHash:'b75b4505b1b8e6c4ab73fba1d8600691adb7be2cc8da2a77ee52d5e19c6e543e',worker:'93724e8b-1a4e-41ab-ba5a-1759bfb8a0cc',scriptEtag:'88f6a917a64c75dda70dd40bb76cc74c8607790400fd50349095ec7fe615dc42',applicationName:'crate-pds-pds'});
const fail=()=>new Error('Read-only application attestation refused');
const object=v=>v!==null&&typeof v==='object'&&!Array.isArray(v);
// Durable Object namespace tags are 32 hex characters; Worker version IDs remain UUIDs.
const namespaceTag=v=>typeof v==='string'&&/^[a-f0-9]{32}$/.test(v);
const uuid=v=>typeof v==='string'&&/^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(v);
const sha=v=>createHash('sha256').update(v).digest('hex');
function context(env){
 if(env.GITHUB_ACTIONS!=='true'||env.GITHUB_REPOSITORY!=='brittanyellich/vlpds'||env.GITHUB_REF!=='refs/heads/main'||env.GITHUB_EVENT_NAME!=='workflow_dispatch'||env.GITHUB_WORKFLOW!=='Attest protected OFF application settings (read only)'||env.GITHUB_RUN_ATTEMPT!=='1'||env.REVIEWED_HEAD!==env.GITHUB_SHA||!(/^[a-f0-9]{40}$/).test(env.GITHUB_SHA??'')||!(/^[1-9][0-9]{0,19}$/).test(env.GITHUB_RUN_ID??''))throw fail();
}
export async function runApplicationAttestation(env,{fetchImpl,baseline=APP_BASELINE,now=()=>Math.floor(Date.now()/1000)}={}){
 context(env);
 const receipt={version:1,kind:'exp710-app-settings-workflow',readOnly:true,head:env.GITHUB_SHA,run:env.GITHUB_RUN_ID,runAttempt:1,result:'refused',failedStage:'protected-config',identityHash:null,settingsHash:null,observedAt:null,readyForStage:false};
 const controller=new AbortController();let globalTimer,stage='protected-config';
 try{
  const account=env.CLOUDFLARE_ACCOUNT_ID,token=env.CLOUDFLARE_API_TOKEN,pins=structuredClone(baseline);
  if(typeof env.DEPLOY_CONFIG!=='string'||Buffer.byteLength(env.DEPLOY_CONFIG)>1048576)throw fail();
  const config=JSON.parse(effectiveOffConfig(env.DEPLOY_CONFIG,{AGENT_A2A_ENABLED:env.AGENT_A2A_ENABLED,AGENT_A2A_RUNTIME:env.AGENT_A2A_RUNTIME}));
  if(!/^[a-f0-9]{32}$/.test(account??'')||sha(account)!==pins.accountHash||config.account_id!==account||config.name!=='crate-pds'||!['src/index.ts','../src/index.ts'].includes(config.main)||config.containers?.length!==1)throw fail();
  const container=config.containers[0];
  if(!object(container)||container.class_name!=='Pds'||container.scheduling_policy!=='durable_object'||!container.images?.pds||Object.keys(container.images).length!==1||Object.keys(container).some(k=>!['class_name','scheduling_policy','images',...KNOWN_CONTAINER_SETTINGS].includes(k)))throw fail();
  const desired=Object.fromEntries(Object.entries(container).filter(([k])=>KNOWN_CONTAINER_SETTINGS.includes(k)));const normalized=normalizeDesiredAppSettings(desired);if(normalized.name!==undefined&&normalized.name!==pins.applicationName)throw fail();
  if(typeof fetchImpl!=='function'||typeof token!=='string'||token.length===0||token.length>8192||!(/^[\x21-\x7e]+$/).test(token)||!uuid(pins.worker)||!(/^[a-f0-9]{64}$/).test(pins.scriptEtag??'')||pins.applicationName!=='crate-pds-pds')throw fail();
  const started=now();if(!Number.isSafeInteger(started)||started<0)throw fail();
  let count=0,appUrl=null;
  const script=`https://api.cloudflare.com/client/v4/accounts/${account}/workers/scripts/crate-pds`,versionUrl=script+'/versions/'+pins.worker;
  const readOnlyFetch=(url,options)=>{
   const time=now();if(controller.signal.aborted||options?.method!=='GET'||options?.redirect!=='error'||options?.body!==undefined||![versionUrl,script+'/deployments',appUrl].includes(url)||typeof url!=='string'||++count>7||!Number.isSafeInteger(time)||time<started||time-started>30)throw fail();
   return fetchImpl(url,{...options,signal:options.signal?AbortSignal.any([options.signal,controller.signal]):controller.signal});
  };
  async function discovery(){
   stage='baseline-version';const requestController=new AbortController();let timer;
   try{return await Promise.race([(async()=>{
    const response=await readOnlyFetch(versionUrl,{method:'GET',redirect:'error',signal:requestController.signal,headers:{Authorization:`Bearer ${token}`,Accept:'application/json','Accept-Encoding':'identity','Cache-Control':'no-store'}});
    if(controller.signal.aborted||requestController.signal.aborted||response.status!==200||response.redirected||response.url&&response.url!==versionUrl||response.headers.get('content-type')?.split(';')[0]!=='application/json'||response.headers.has('content-encoding')&&response.headers.get('content-encoding')!=='identity')throw fail();
    const length=response.headers.get('content-length');if(length!==null&&(!/^[0-9]+$/.test(length)||Number(length)>65536))throw fail();
    const reader=response.body.getReader(),parts=[];let size=0;try{while(true){const r=await reader.read();if(r.done)break;size+=r.value.length;if(size>65536)throw fail();parts.push(Buffer.from(r.value));}}finally{await reader.cancel().catch(()=>{});}
    const body=JSON.parse(Buffer.concat(parts).toString('utf8')),v=body?.result,b=v?.resources?.bindings,apps=v?.resources?.script_runtime?.containers;
    if(body?.success!==true||Object.hasOwn(body,'errors')&&(!Array.isArray(body.errors)||body.errors.length)||v?.id!==pins.worker||v.resources?.script?.etag!==pins.scriptEtag||!Array.isArray(b)||b.length>128||new Set(b.map(x=>x?.name)).size!==b.length||!Array.isArray(apps)||apps.length!==1||apps[0]?.class_name!=='Pds'||apps[0].name!==pins.applicationName)throw fail();
    const selected=b.filter(x=>x?.name==='PDS'&&x.type==='durable_object_namespace'&&x.class_name==='Pds'&&(x.script_name===undefined||x.script_name==='crate-pds'));
    if(selected.length!==1||!namespaceTag(selected[0].namespace_id))throw fail();return selected[0].namespace_id;
   })(),new Promise((_,reject)=>{timer=setTimeout(()=>{requestController.abort();reject(fail());},5000);})]);}finally{clearTimeout(timer);requestController.abort();}
  }
  const operation=async()=>{
   const namespaceId=await discovery();if(controller.signal.aborted)throw fail();appUrl=`https://api.cloudflare.com/client/v4/accounts/${account}/containers/applications/${namespaceId}`;
   stage='attestation';const r=await attestApplicationSettings({account,token,expected:{...pins,namespaceId},desired,fetchImpl:readOnlyFetch,now});
   if(r.result!=='matched'&&!APP_ATTESTATION_CATEGORIES.includes(r.failedStage))throw fail();
   const ended=now();if(controller.signal.aborted||!Number.isSafeInteger(ended)||ended<started||ended-started>30)throw fail();
   Object.assign(receipt,{result:r.result,failedStage:r.failedStage,identityHash:r.identityHash,settingsHash:r.settingsHash,observedAt:r.observedAt});
  };
  await Promise.race([operation(),new Promise((_,reject)=>{globalTimer=setTimeout(()=>{controller.abort();reject(fail());},30000);})]);
 }catch{receipt.result='refused';receipt.failedStage=stage;receipt.identityHash=null;receipt.settingsHash=null;receipt.observedAt=null;}finally{clearTimeout(globalTimer);controller.abort();}
 return receipt;
}
export function writeApplicationReceipt(directory,receipt){
 const fields=['version','kind','readOnly','head','run','runAttempt','result','failedStage','identityHash','settingsHash','observedAt','readyForStage'];
 if(!object(receipt)||Object.keys(receipt).length!==fields.length||Object.keys(receipt).some(k=>!fields.includes(k))||receipt.version!==1||receipt.kind!=='exp710-app-settings-workflow'||receipt.readOnly!==true||receipt.readyForStage!==false||!(/^[a-f0-9]{40}$/).test(receipt.head??'')||!(/^[1-9][0-9]{0,19}$/).test(receipt.run??'')||receipt.runAttempt!==1)throw fail();
 const matched=receipt.result==='matched'&&receipt.failedStage===null&&[receipt.identityHash,receipt.settingsHash].every(h=>/^[a-f0-9]{64}$/.test(h??''))&&Number.isSafeInteger(receipt.observedAt)&&receipt.observedAt>=0;
 const refused=receipt.result==='refused'&&['protected-config','baseline-version','attestation',...APP_ATTESTATION_CATEGORIES].includes(receipt.failedStage)&&receipt.identityHash===null&&receipt.settingsHash===null&&receipt.observedAt===null;
 if((!matched&&!refused)||!isAbsolute(directory??'')||Buffer.byteLength(JSON.stringify(receipt))>2048)throw fail();writeFileSync(join(directory,'exp710-app-settings-attestation.json'),JSON.stringify(receipt),{mode:0o600,flag:'wx'});
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
 try{context(process.env);const receipt=await runApplicationAttestation(process.env,{fetchImpl:fetch});writeApplicationReceipt(process.env.RUNNER_TEMP,receipt);}catch{console.error('Read-only application attestation refused');process.exitCode=1;}
}

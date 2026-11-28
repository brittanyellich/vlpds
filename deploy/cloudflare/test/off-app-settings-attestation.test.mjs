import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {attestApplicationSettings,normalizeDesiredAppSettings,APP_ATTESTATION_CATEGORIES} from '../scripts/off-app-settings-attestation.mjs';
const account='a'.repeat(32),token='synthetic-PRIVATE-token',worker='93724e8b-1a4e-41ab-ba5a-1759bfb8a0cc',namespace='11111111111141118111111111111111';
const expected={accountHash:createHash('sha256').update(account).digest('hex'),worker,scriptEtag:'b'.repeat(64),namespaceId:namespace,applicationName:'crate-pds-pds'};
const desired={name:'crate-pds-pds',ssh:{enabled:true,port:22},authorized_keys:[{name:'synthetic',public_key:'synthetic-PRIVATE-public-key'}],observability:{logs:{enabled:false}},unsafe:{configuration:{experimental_flags:['flag-b','flag-a']}}};
function fixture(patch=()=>{}){
 const root=`https://api.cloudflare.com/client/v4/accounts/${account}`,script=root+'/workers/scripts/crate-pds';
 const urls={deployment:script+'/deployments',version:script+'/versions/'+worker,application:root+'/containers/applications/'+namespace};
 const bodies={deployment:{success:true,result:{deployments:[{id:'synthetic-deployment',versions:[{version_id:worker,percentage:100}]}]}},version:{success:true,result:{id:worker,resources:{script:{etag:expected.scriptEtag},bindings:[{name:'PDS',type:'durable_object_namespace',class_name:'Pds',namespace_id:namespace}],script_runtime:{containers:[{class_name:'Pds',name:'crate-pds-pds'}]}}}},application:{id:namespace,name:'crate-pds-pds',scheduling_policy:'durable_object',durable_objects:{namespace_id:namespace},configuration:{wrangler_ssh:desired.ssh,authorized_keys:desired.authorized_keys,experimental_flags:['flag-a','flag-b']},observability:{logs:{enabled:false}}}};
 const calls=[];const fetchImpl=async(url,options)=>{
  assert.ok(Object.values(urls).includes(url));assert.equal(options.method,'GET');assert.equal(options.redirect,'error');assert.equal(options.headers.Authorization,'Bearer '+token);assert.ok(options.signal instanceof AbortSignal);assert.equal(options.body,undefined);calls.push(url);
  const kind=Object.keys(urls).find(k=>urls[k]===url),body=structuredClone(bodies[kind]);const response=patch({kind,body,number:calls.length,options});return response??Response.json(kind==='application'?{success:true,result:body}:body);
 };
 return {args:{account,token,expected:structuredClone(expected),desired:structuredClone(desired),fetchImpl,now:()=>1800000000},calls};
}
function safe(receipt){assert.deepEqual(Object.keys(receipt),['version','kind','readOnly','result','failedStage','identityHash','settingsHash','observedAt','readyForStage']);assert.equal(receipt.readyForStage,false);assert.equal(receipt.readOnly,true);assert.ok(!JSON.stringify(receipt).includes('PRIVATE'));if(receipt.failedStage!==null)assert.ok(APP_ATTESTATION_CATEGORIES.includes(receipt.failedStage));}
test('six exact GETs bind account/Worker/PDS/DO/application and privately compare recognized settings',async()=>{
 const f=fixture(),r=await attestApplicationSettings(f.args);safe(r);assert.equal(r.result,'matched');assert.equal(r.failedStage,null);assert.match(r.settingsHash,/^[a-f0-9]{64}$/);assert.match(r.identityHash,/^[a-f0-9]{64}$/);assert.equal(f.calls.length,6);
 const again=await attestApplicationSettings(fixture().args);assert.deepEqual(r,again);
});
test('bad trusted baseline, credentials, missing injected transport and unsupported desired fields stop before any read',async()=>{
 for(const patch of [{account:'bad'},{token:'\nPRIVATE'},{fetchImpl:undefined},{expected:{...expected,accountHash:'0'.repeat(64)}},{expected:{...expected,namespaceId:'bad'}},{desired:{instance_type:'basic'}},{desired:{ssh:{enabled:'true'}}},{desired:{unsafe:{configuration:{unsupported:'PRIVATE'}}}},{desired:{authorized_keys:[{name:'x',public_key:'PRIVATE'},{name:'x',public_key:'PRIVATE'}]}}]){
  const f=fixture(),r=await attestApplicationSettings({...f.args,...patch});safe(r);assert.equal(r.result,'refused');assert.equal(f.calls.length,0);
 }
});
test('deployment, script, duplicate binding, namespace and application ambiguity fail closed',async()=>{
 for(const [kind,mutate,label] of [
  ['deployment',b=>b.result.deployments[0].versions.push({version_id:worker,percentage:0}),'deployment-identity'],
  ['deployment',b=>b.result.deployments[0].versions[0].percentage=50,'deployment-identity'],
  ['version',b=>b.result.resources.script.etag='c'.repeat(64),'worker-identity'],
  ['version',b=>b.result.resources.bindings.push(b.result.resources.bindings[0]),'worker-identity'],
  ['version',b=>b.result.resources.bindings[0].namespace_id='other','worker-identity'],
  ['version',b=>b.result.resources.script_runtime.containers.push(b.result.resources.script_runtime.containers[0]),'worker-identity'],
  ['application',b=>b.id='other','application-identity'],
  ['application',b=>b.durable_objects.namespace_id='other','application-identity'],
  ['application',b=>b.name='other','application-identity'],
  ['application',b=>b.scheduling_policy='default','application-identity'],
  ['application',b=>b.id='wrong','application-identity']]){
  const f=fixture(x=>{if(x.kind===kind)mutate(x.body);}),r=await attestApplicationSettings(f.args);safe(r);assert.equal(r.failedStage,label);assert.equal(r.identityHash,null);assert.equal(r.settingsHash,null);
 }
});
test('only explicitly desired settings are compared; missing values and any desired drift fail',async()=>{
 for(const mutate of [b=>b.configuration.wrangler_ssh.enabled=false,b=>b.configuration.authorized_keys=[],b=>delete b.configuration.wrangler_ssh,b=>b.observability.logs.enabled=true,b=>b.configuration.experimental_flags=['other']]){
  const f=fixture(x=>{if(x.kind==='application')mutate(x.body);}),r=await attestApplicationSettings(f.args);safe(r);assert.equal(r.failedStage,'settings-match');
 }
 const f=fixture(x=>{if(x.kind==='application')x.body.configuration.unrelated='PRIVATE';});f.args.desired={ssh:desired.ssh};assert.equal((await attestApplicationSettings(f.args)).result,'matched');
});
test('stable before/after version, deployment and full application snapshots required',async()=>{
 for(const kind of ['deployment','version','application']){
  const f=fixture(x=>{if(x.number>3&&x.kind===kind){const snapshot=kind==='deployment'?x.body.result.deployments[0]:kind==='version'?x.body.result:x.body;snapshot.synthetic_drift='PRIVATE';}}),r=await attestApplicationSettings(f.args);safe(r);assert.equal(r.failedStage,'stability');
 }
 let time=1800000000;const f=fixture(x=>{if(x.number===4)time+=31;});f.args.now=()=>time;const r=await attestApplicationSettings(f.args);safe(r);assert.equal(r.failedStage,'provider-read');assert.equal(f.calls.length,4);
});
test('HTTP failures, redirects, ambiguous envelope, oversized responses and private errors are sanitized',async()=>{
 for(const response of [()=>new Response('PRIVATE',{status:403}),()=>new Response('PRIVATE',{status:302}),()=>new Response('PRIVATE',{headers:{'content-type':'text/plain'}}),()=>new Response('x',{headers:{'content-type':'application/json','content-length':'65537'}}),()=>new Response('x'.repeat(65537),{headers:{'content-type':'application/json'}}),()=>Response.json([]),()=>Response.json({success:false}),()=>{throw new Error('PRIVATE provider failure');}]){
  const f=fixture(()=>response()),r=await attestApplicationSettings(f.args);safe(r);assert.equal(r.result,'refused');assert.ok(['provider-read','deployment-identity'].includes(r.failedStage));
 }
});
test('request deadline bounds an injected transport that ignores abort',async()=>{
 const f=fixture();f.args.fetchImpl=()=>new Promise(()=>{});const started=Date.now(),r=await attestApplicationSettings(f.args);safe(r);assert.equal(r.failedStage,'provider-read');assert.ok(Date.now()-started<7000);
});
test('normalization follows DO-specific private setting names and has no CLI or default network path',()=>{
 const n=normalizeDesiredAppSettings(desired);assert.deepEqual(n.wrangler_ssh,desired.ssh);assert.deepEqual(n.experimental_flags,['flag-a','flag-b']);
 const source=readFileSync(new URL('../scripts/off-app-settings-attestation.mjs',import.meta.url),'utf8');assert.ok(!/process\.env|process\.argv|fetchImpl=fetch|node:(fs|child_process)/.test(source));
});

test('Containers requires the v4 HTTP envelope, not generated-client unwrapped data',async()=>{
 for(const response of [body=>body,body=>({success:false,result:body}),body=>({success:true,result:body,errors:[{message:'PRIVATE'}]}),body=>({success:true,result:[body]}),body=>({success:true,result:body,id:'ambiguous'}),body=>({success:true,result:body,errors:{message:'PRIVATE'}}),body=>({success:true,result:body,errors:'PRIVATE'})]){
  const f=fixture(x=>x.kind==='application'?Response.json(response(x.body)):undefined),r=await attestApplicationSettings(f.args);safe(r);assert.equal(r.failedStage,'application-identity');
 }
});

test('malformed or nonempty v4 errors refuse at Workers endpoints as well',async()=>{
 for(const kind of ['deployment','version'])for(const errors of [{message:'PRIVATE'},'PRIVATE',[{message:'PRIVATE'}]]){
  const f=fixture(x=>{if(x.kind===kind)x.body.errors=errors;}),r=await attestApplicationSettings(f.args);safe(r);assert.equal(r.failedStage,kind==='deployment'?'deployment-identity':'worker-identity');
 }
});

test('namespace input rejects UUIDs and noncanonical tags without GETs',async()=>{
 for(const namespaceId of ['11111111-1111-4111-8111-111111111111','1'.repeat(31),'1'.repeat(33),'A'.repeat(32),'../other']){let calls=0;const r=await attestApplicationSettings({account,token,expected:{...expected,namespaceId},desired:{ssh:{enabled:false}},fetchImpl:async()=>{calls++;throw Error('unexpected');}});assert.equal(r.failedStage,'input');assert.equal(calls,0);}
});

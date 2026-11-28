import test from 'node:test';import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';import {readFileSync,mkdtempSync,readdirSync,statSync,rmSync} from 'node:fs';import {tmpdir} from 'node:os';import {join} from 'node:path';import {spawnSync} from 'node:child_process';
import {APP_BASELINE,runApplicationAttestation,writeApplicationReceipt} from '../scripts/off-app-settings-workflow.mjs';import {OFF_STAGE} from '../scripts/off-staging-plan.mjs';
const account='a'.repeat(32),namespace='11111111111141118111111111111111',baseline={...APP_BASELINE,accountHash:createHash('sha256').update(account).digest('hex')};
function fixture(change=()=>{}){
 const config={name:'crate-pds',account_id:account,main:'src/index.ts',vars:{ordinary:'PRIVATE'},containers:[{class_name:'Pds',scheduling_policy:'durable_object',images:{pds:{image:'synthetic'}},ssh:{enabled:true,port:22},authorized_keys:[{name:'synthetic',public_key:'PRIVATE-public-key'}]}]};
 const env={GITHUB_ACTIONS:'true',GITHUB_REPOSITORY:'brittanyellich/vlpds',GITHUB_REF:'refs/heads/main',GITHUB_EVENT_NAME:'workflow_dispatch',GITHUB_WORKFLOW:'Attest protected OFF application settings (read only)',GITHUB_RUN_ATTEMPT:'1',GITHUB_SHA:'a'.repeat(40),REVIEWED_HEAD:'a'.repeat(40),GITHUB_RUN_ID:'123',CLOUDFLARE_ACCOUNT_ID:account,CLOUDFLARE_API_TOKEN:'PRIVATE-token',DEPLOY_CONFIG:JSON.stringify(config),AGENT_A2A_ENABLED:'false',AGENT_A2A_RUNTIME:'native-profile-v1'};
 const calls=[],fetchImpl=async(url,options)=>{
  assert.equal(options.method,'GET');assert.equal(options.redirect,'error');assert.equal(options.body,undefined);assert.equal(options.headers.Authorization,'Bearer PRIVATE-token');assert.equal(new URL(url).hostname,'api.cloudflare.com');calls.push(url);
  let kind,body;if(url.endsWith('/deployments')){kind='deployments';body={success:true,result:{deployments:[{id:'synthetic',versions:[{version_id:baseline.worker,percentage:100}]}]}};}
  else if(url.endsWith('/versions/'+baseline.worker)){kind='version';body={success:true,result:{id:baseline.worker,resources:{script:{etag:baseline.scriptEtag},bindings:[{name:'PDS',type:'durable_object_namespace',class_name:'Pds',namespace_id:namespace}],script_runtime:{containers:[{class_name:'Pds',name:baseline.applicationName}]}}}};}
  else {assert.ok(url.endsWith('/containers/applications/'+namespace));kind='application';body={success:true,result:{id:namespace,name:baseline.applicationName,scheduling_policy:'durable_object',durable_objects:{namespace_id:namespace},configuration:{wrangler_ssh:config.containers[0].ssh,authorized_keys:config.containers[0].authorized_keys}}};}
  return change({kind,body,count:calls.length})??Response.json(body);
 };
 return {config,env,calls,options:{baseline,fetchImpl,now:()=>1800000000}};
}
function safe(r){assert.deepEqual(Object.keys(r),['version','kind','readOnly','head','run','runAttempt','result','failedStage','identityHash','settingsHash','observedAt','readyForStage']);assert.ok(!JSON.stringify(r).includes('PRIVATE'));assert.equal(r.readyForStage,false);}
test('fixed production baseline and seven bounded GETs ground discovered namespace in exact version',async()=>{
 assert.equal(APP_BASELINE.worker,OFF_STAGE.worker);assert.equal(APP_BASELINE.accountHash,OFF_STAGE.accountHash);assert.equal(APP_BASELINE.scriptEtag,OFF_STAGE.script);
 const f=fixture(),r=await runApplicationAttestation(f.env,f.options);safe(r);assert.equal(r.result,'matched');assert.equal(f.calls.length,7);assert.equal(r.observedAt,1800000000);
});
test('context guard prevents all reads and protected config parsing on untrusted invocation',async()=>{
 for(const patch of [{GITHUB_EVENT_NAME:'push'},{GITHUB_RUN_ATTEMPT:'2'},{GITHUB_REF:'refs/heads/other'},{REVIEWED_HEAD:'b'.repeat(40)},{GITHUB_WORKFLOW:'other'},{GITHUB_REPOSITORY:'other/repo'}]){const f=fixture();await assert.rejects(runApplicationAttestation({...f.env,...patch},f.options),/^Error: Read-only application attestation refused$/);assert.equal(f.calls.length,0);}
});
test('invalid/unsupported private configuration refuses without requests or values',async()=>{
 for(const mutate of [c=>c.account_id='b'.repeat(32),c=>c.containers[0].scheduling_policy='default',c=>c.containers[0].instance_type='basic',c=>c.containers[0].ssh={enabled:'true'},c=>c.vars.AGENT_A2A_EXTRA='PRIVATE',c=>c.containers[0].images.extra={image:'PRIVATE'}]){const f=fixture();mutate(f.config);f.env.DEPLOY_CONFIG=JSON.stringify(f.config);const r=await runApplicationAttestation(f.env,f.options);safe(r);assert.equal(r.failedStage,'protected-config');assert.equal(f.calls.length,0);}
 const f=fixture();f.env.DEPLOY_CONFIG='PRIVATE-invalid-json';const r=await runApplicationAttestation(f.env,f.options);safe(r);assert.equal(r.result,'refused');assert.equal(f.calls.length,0);
});
test('baseline discovery rejects ambiguous bindings, wrong ETag/Worker and error envelopes before app read',async()=>{
 for(const mutate of [b=>b.result.id='other',b=>b.result.resources.script.etag='c'.repeat(64),b=>b.result.resources.bindings.push(b.result.resources.bindings[0]),b=>b.result.resources.bindings[0].namespace_id='bad',b=>b.result.resources.script_runtime.containers.push(b.result.resources.script_runtime.containers[0]),b=>b.errors={message:'PRIVATE'}]){const f=fixture(x=>{if(x.kind==='version')mutate(x.body);});const r=await runApplicationAttestation(f.env,f.options);safe(r);assert.equal(r.failedStage,'baseline-version');assert.equal(f.calls.length,1);}
});
test('bootstrap byte/HTTP errors and later settings drift produce only fixed refusals',async()=>{
 for(const response of [()=>new Response('PRIVATE',{status:403}),()=>new Response('PRIVATE',{headers:{'content-type':'application/json','content-length':'65537'}}),()=>new Response('x'.repeat(65537),{headers:{'content-type':'application/json'}}),()=>{throw new Error('PRIVATE');}]){const f=fixture(()=>response()),r=await runApplicationAttestation(f.env,f.options);safe(r);assert.equal(r.failedStage,'baseline-version');}
 const f=fixture(x=>{if(x.kind==='application')x.body.result.configuration.authorized_keys=[];}),r=await runApplicationAttestation(f.env,f.options);safe(r);assert.equal(r.failedStage,'settings-match');
});
test('exclusive bounded receipt schema/file rejects overwrite, raw additions and local invocation',async t=>{
 const dir=mkdtempSync(join(tmpdir(),'app-attestation-synthetic-'));t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const f=fixture(),r=await runApplicationAttestation(f.env,f.options);writeApplicationReceipt(dir,r);const p=join(dir,'exp710-app-settings-attestation.json');assert.equal(statSync(p).mode&0o777,0o600);assert.ok(statSync(p).size<2048);assert.deepEqual(JSON.parse(readFileSync(p)),r);
 assert.throws(()=>writeApplicationReceipt(dir,r));assert.throws(()=>writeApplicationReceipt(dir,{...r,private:'PRIVATE'}));assert.throws(()=>writeApplicationReceipt(dir,{...r,result:'refused'}));
 const other=mkdtempSync(join(tmpdir(),'app-attestation-local-'));t.after(()=>rmSync(other,{recursive:true,force:true}));const cli=spawnSync(process.execPath,[new URL('../scripts/off-app-settings-workflow.mjs',import.meta.url).pathname],{env:{RUNNER_TEMP:other},encoding:'utf8'});assert.equal(cli.status,1);assert.equal(cli.stdout,'');assert.equal(cli.stderr.trim(),'Read-only application attestation refused');assert.deepEqual(readdirSync(other),[]);
});
test('manual workflow has exact read permissions, only existing three secrets and no execution hooks',()=>{
 const w=readFileSync(new URL('../../../.github/workflows/cloudflare-off-app-attestation.yml',import.meta.url),'utf8');assert.match(w,/workflow_dispatch:/);assert.ok(!/^  (push|pull_request|schedule|workflow_run):/m.test(w));assert.match(w,/permissions:\n  contents: read\nconcurrency:/);assert.ok(!/write|DEPLOY_TOKEN|GH_TOKEN|npm |wrangler|operation:|exclusive_window/.test(w));assert.deepEqual([...w.matchAll(/secrets\.([A-Z_]+)/g)].map(m=>m[1]),['VLPDS_CLOUDFLARE_CONFIG_JSON','CLOUDFLARE_ACCOUNT_ID','CLOUDFLARE_API_TOKEN']);assert.deepEqual([...w.matchAll(/vars\.([A-Z0-9_]+)/g)].map(m=>m[1]),['AGENT_A2A_ENABLED','AGENT_A2A_RUNTIME']);assert.match(w,/persist-credentials: false/);assert.match(w,/github.run_attempt == 1/);assert.match(w,/environment: production/);
});

test('bootstrap timeout and total observation freshness are bounded without output leakage',async()=>{
 const f=fixture();f.options.fetchImpl=()=>new Promise(()=>{});const started=Date.now(),r=await runApplicationAttestation(f.env,f.options);safe(r);assert.equal(r.failedStage,'baseline-version');assert.ok(Date.now()-started<7000);
 let time=1800000000;const g=fixture(x=>{if(x.count===1)time+=31;});g.options.now=()=>time;const stale=await runApplicationAttestation(g.env,g.options);safe(stale);assert.equal(stale.result,'refused');assert.equal(stale.identityHash,null);assert.equal(g.calls.length,1);
});

test('namespace discovery rejects UUIDs, wrong-length tags and URL syntax before application read',async()=>{
 for(const value of ['11111111-1111-4111-8111-111111111111','1'.repeat(31),'1'.repeat(33),'A'.repeat(32),'../applications/other','']){const f=fixture(x=>{if(x.kind==='version')x.body.result.resources.bindings[0].namespace_id=value;});const r=await runApplicationAttestation(f.env,f.options);safe(r);assert.equal(r.failedStage,'baseline-version');assert.equal(f.calls.length,1);}
});

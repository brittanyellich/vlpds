import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {isDeepStrictEqual} from 'node:util';
import {OFF_STAGE as P,offImage,prepareOffStageConfig} from '../scripts/off-staging-plan.mjs';
import {validateStageConfig,createOffDiagnostics,OFF_STAGE_CATEGORIES} from '../scripts/off-staging-transport.mjs';
import {projectOffConfig,offConfigReceipt} from '../scripts/off-config-projection.mjs';
import {CONFIG_SHAPE_CATEGORIES,OFF_CONFIG_CANDIDATE} from '../scripts/off-config-shape.mjs';
const fail=()=>new Error('synthetic refusal');
// Frozen pre-extraction predicate: parity protects against an accidental relaxation.
function legacyValidate(config){
 const allowed=['$schema','name','main','account_id','compatibility_date','compatibility_flags','workers_dev','preview_urls','routes','containers','durable_objects','migrations','vars','observability','keep_vars'];
 if(Object.keys(config).some(k=>!allowed.includes(k))||config.compatibility_date!=='2026-11-05'||JSON.stringify(config.compatibility_flags)!==JSON.stringify(['nodejs_compat'])||config.workers_dev!==false||config.preview_urls!==false||config.keep_vars===true)throw fail();
 if(!isDeepStrictEqual(config.containers,[{class_name:'Pds',scheduling_policy:'durable_object',images:{pds:{image:offImage(config.account_id,P.candidate)}}}]))throw fail();
 const patterns=['pds.crate.social/*','admin.crate.social/*','*.crate.social/.well-known/atproto-did'];
 if(config.routes?.length!==3||new Set(config.routes.map(r=>r.pattern)).size!==3||config.routes.some(r=>!patterns.includes(r.pattern)||r.zone_name!=='crate.social'||Object.keys(r).some(k=>!['pattern','zone_name'].includes(k))))throw fail();
 if(!isDeepStrictEqual(config.durable_objects,{bindings:[{name:'PDS',class_name:'Pds'}]})||!isDeepStrictEqual(config.migrations,[{tag:'v1',new_sqlite_classes:['Pds']}]))throw fail();
 if(config.observability!==undefined&&!isDeepStrictEqual(config.observability,{enabled:false}))throw fail();
}

const config=()=>{const c=JSON.parse(readFileSync(new URL('../wrangler.agent-a2a.jsonc',import.meta.url)));c.account_id='a'.repeat(32);c.vars.ENABLED='true';c.vars.ADMIN_HOST='admin.crate.social';c.routes.push({pattern:'admin.crate.social/*',zone_name:'crate.social'});return c;};
const env=c=>({DEPLOY_CONFIG:JSON.stringify(c),AGENT_A2A_ENABLED:'false',AGENT_A2A_RUNTIME:'native-profile-v1',CLOUDFLARE_ACCOUNT_ID:'a'.repeat(32),CLOUDFLARE_API_TOKEN:'synthetic',DEPLOY_TOKEN:'a'.repeat(64)});
const cases=[
 ['config-allowed-fields',c=>c.synthetic='SECRET'],
 ['config-compatibility',c=>c.compatibility_date='SECRET'],
 ['config-compatibility',c=>c.compatibility_flags.push('SECRET')],
 ['config-compatibility',c=>c.workers_dev=true],
 ['config-compatibility',c=>c.preview_urls=true],
 ['config-container-unknown-fields',c=>c.containers[0].synthetic='SECRET'],
 ['config-routes',c=>c.routes[0].zone_name='SECRET'],
 ['config-routes',c=>c.routes[0].synthetic='SECRET'],
 ['config-durable-objects',c=>c.durable_objects.code_update_strategy={mode:'immediate'}],
 ['config-migrations',c=>c.migrations.push({tag:'SECRET'})],
 ['config-observability',c=>c.observability={enabled:true}],
];
test('all eleven synthetic drift cases keep old predicates and identical fixed labels in both paths',()=>{
 assert.equal(OFF_CONFIG_CANDIDATE,P.candidate);
 const pristine=config(),bytes=JSON.stringify(pristine);assert.equal(projectOffConfig(bytes,env(pristine)).result,'passed');
 const prepared=prepareOffStageConfig(env(pristine));legacyValidate(prepared);validateStageConfig(prepared);
 for(const [label,change] of cases){
  const c=config();change(c);const before=JSON.stringify(c),e=env(c),p=prepareOffStageConfig(e);
  assert.throws(()=>legacyValidate(p));const diagnostics=createOffDiagnostics();
  assert.throws(()=>validateStageConfig(p,{onStage:diagnostics.mark}));diagnostics.capture();
  assert.deepEqual(diagnostics.snapshot(),{version:1,failedStage:label});
  assert.deepEqual(projectOffConfig(e.DEPLOY_CONFIG,e),{result:'refused',failedStage:label});
  assert.equal(JSON.stringify(c),before);assert.ok(!JSON.stringify(diagnostics.snapshot()).includes('SECRET'));
 }
 for(const label of CONFIG_SHAPE_CATEGORIES)assert.ok(OFF_STAGE_CATEGORIES.includes(label));
});
test('version two receipt binds complete shape diagnostic to exact run and contains only fixed schema',()=>{
 const e={...env(config()),GITHUB_ACTIONS:'true',GITHUB_REPOSITORY:'brittanyellich/vlpds',GITHUB_REF:'refs/heads/main',GITHUB_EVENT_NAME:'workflow_dispatch',GITHUB_WORKFLOW:'Project protected OFF config (read only)',GITHUB_RUN_ATTEMPT:'1',GITHUB_SHA:'a'.repeat(40),REVIEWED_HEAD:'a'.repeat(40),GITHUB_RUN_ID:'123'};
 const expected={version:2,kind:'exp710-off-config-projection',readOnly:true,scope:'protected-off-config-and-deployment-shape',head:e.GITHUB_SHA,run:'123',runAttempt:1,result:'passed',failedStage:null,readyForStage:false};
 assert.deepEqual(offConfigReceipt(e),expected);
 const c=config();c.observability={enabled:true};assert.deepEqual(offConfigReceipt({...e,DEPLOY_CONFIG:JSON.stringify(c)}),{...expected,result:'refused',failedStage:'config-observability'});
 for(const patch of [{GITHUB_RUN_ATTEMPT:'2'},{REVIEWED_HEAD:'b'.repeat(40)},{GITHUB_EVENT_NAME:'push'}])assert.throws(()=>offConfigReceipt({...e,...patch}));
});
test('shape module is IO-free and uses no provider or credential interface',()=>{
 const source=readFileSync(new URL('../scripts/off-config-shape.mjs',import.meta.url),'utf8');
 assert.deepEqual([...source.matchAll(/from '([^']+)'/g)].map(m=>m[1]),['node:util']);
 assert.ok(!/fetch\(|process\.|node:(fs|child_process)|CLOUDFLARE_API_TOKEN|DEPLOY_TOKEN/.test(source));
});

test('container subcategories distinguish input, core, image map, known and unknown extras without allowing any',()=>{
 const cases=[
  ['config-container-account-image',c=>c.account_id='SECRET'],
  ['config-container-input',c=>c.containers=[]],
  ['config-container-input',c=>c.containers=[null]],
  ['config-container-image-map',c=>delete c.containers[0].images.pds],
  ['config-container-image-map',c=>c.containers[0].images.extra={image:'SECRET'}],
  ['config-container-core',c=>c.containers[0].class_name='SECRET'],
  ['config-container-core',c=>c.containers[0].scheduling_policy='default'],
  ['config-container-known-settings',c=>c.containers[0].authorized_keys=[{name:'SECRET',public_key:'SECRET'}]],
  ['config-container-known-settings',c=>c.containers[0].ssh={enabled:true}],
  ['config-container-unknown-fields',c=>c.containers[0].instance_type='basic'],
  ['config-container-unknown-fields',c=>c.containers[0].synthetic_secret='SECRET'],
 ];
 for(const [label,change] of cases){
  const c=config();change(c);const before=JSON.stringify(c),e=env(c);
  assert.deepEqual(projectOffConfig(e.DEPLOY_CONFIG,e),{result:'refused',failedStage:label});
  const receipt=offConfigReceipt({...e,GITHUB_ACTIONS:'true',GITHUB_REPOSITORY:'brittanyellich/vlpds',GITHUB_REF:'refs/heads/main',GITHUB_EVENT_NAME:'workflow_dispatch',GITHUB_WORKFLOW:'Project protected OFF config (read only)',GITHUB_RUN_ATTEMPT:'1',GITHUB_SHA:'a'.repeat(40),REVIEWED_HEAD:'a'.repeat(40),GITHUB_RUN_ID:'123'});
  assert.deepEqual(Object.keys(receipt),['version','kind','readOnly','scope','head','run','runAttempt','result','failedStage','readyForStage']);assert.equal(receipt.version,2);assert.equal(receipt.failedStage,label);assert.equal(receipt.readyForStage,false);assert.ok(!JSON.stringify(receipt).includes('SECRET'));
  // Compare shared validator parity once the unchanged preparation accepts input.
  if(['config-container-known-settings','config-container-unknown-fields'].includes(label)){
   const prepared=prepareOffStageConfig(e),diagnostics=createOffDiagnostics();
   assert.throws(()=>legacyValidate(prepared));assert.throws(()=>validateStageConfig(prepared,{onStage:diagnostics.mark}));diagnostics.capture();
   assert.deepEqual(diagnostics.snapshot(),{version:1,failedStage:label});
  }
  assert.equal(JSON.stringify(c),before);assert.ok(!JSON.stringify(projectOffConfig(e.DEPLOY_CONFIG,e)).includes('SECRET'));
 }
});
test('all recognized settings remain refused, including mixed unknown fields and input image drift',async()=>{
 const {KNOWN_CONTAINER_SETTINGS}=await import('../scripts/off-config-shape.mjs');
 for(const key of KNOWN_CONTAINER_SETTINGS){const c=config();c.containers[0][key]='SECRET';const e=env(c);assert.equal(projectOffConfig(e.DEPLOY_CONFIG,e).failedStage,'config-container-known-settings');}
 const c=config();c.containers[0].ssh={enabled:true};c.containers[0].synthetic='SECRET';assert.equal(projectOffConfig(JSON.stringify(c),env(c)).failedStage,'config-container-unknown-fields');
 const p=prepareOffStageConfig(env(config()));p.containers[0].images.pds.image='SECRET';assert.throws(()=>legacyValidate(p));const d=createOffDiagnostics();assert.throws(()=>validateStageConfig(p,{onStage:d.mark}));d.capture();assert.equal(d.snapshot().failedStage,'config-container-image-map');
});

test('enumerable symbol extras retain rejection and receive unknown-field category',()=>{
 const prepared=prepareOffStageConfig(env(config()));prepared.containers[0][Symbol('SECRET')]='SECRET';
 assert.throws(()=>legacyValidate(prepared));const diagnostics=createOffDiagnostics();
 assert.throws(()=>validateStageConfig(prepared,{onStage:diagnostics.mark}));diagnostics.capture();
 assert.deepEqual(diagnostics.snapshot(),{version:1,failedStage:'config-container-unknown-fields'});
 assert.ok(!JSON.stringify(diagnostics.snapshot()).includes('SECRET'));
});

test('unusual prototype drift preserves original exact-equality fallback category',()=>{
 const prepared=prepareOffStageConfig(env(config()));Object.setPrototypeOf(prepared.containers[0],null);
 assert.throws(()=>legacyValidate(prepared));const diagnostics=createOffDiagnostics();
 assert.throws(()=>validateStageConfig(prepared,{onStage:diagnostics.mark}));diagnostics.capture();
 assert.deepEqual(diagnostics.snapshot(),{version:1,failedStage:'config-containers'});
});

test('non-enumerable properties preserve original acceptance and are absent from serialized config',()=>{
 const prepared=prepareOffStageConfig(env(config()));Object.defineProperty(prepared.containers[0],'hidden',{value:'SECRET',enumerable:false});
 legacyValidate(prepared);validateStageConfig(prepared);assert.ok(!JSON.stringify(prepared).includes('SECRET'));
});

// Pure deployment-shape predicates shared by config-only and staging. No IO.
import {isDeepStrictEqual} from 'node:util';
export const CONFIG_SHAPE_CATEGORIES=Object.freeze(['config-allowed-fields','config-compatibility','config-containers','config-routes','config-durable-objects','config-migrations','config-observability']);
export const OFF_CONFIG_CANDIDATE='sha256:ea8627d4e368ca3bd3eafaf8c24765fa3db00c6f0c182853c4feda6bac47a488';
const fail=()=>new Error('OFF deployment shape refused');
export function configCandidateImage(account){
 if(!/^[a-f0-9]{32}$/.test(account??''))throw fail();
 return `registry.cloudflare.com/${account}/vlpds@${OFF_CONFIG_CANDIDATE}`;
}
export function validateDeploymentShape(config,{image,onStage=()=>{}}={}){
 onStage('config-allowed-fields');
 const allowed=['$schema','name','main','account_id','compatibility_date','compatibility_flags','workers_dev','preview_urls','routes','containers','durable_objects','migrations','vars','observability','keep_vars'];
 if(Object.keys(config).some(k=>!allowed.includes(k)))throw fail();
 onStage('config-compatibility');
 if(config.compatibility_date!=='2026-11-05'||JSON.stringify(config.compatibility_flags)!==JSON.stringify(['nodejs_compat'])||config.workers_dev!==false||config.preview_urls!==false||config.keep_vars===true)throw fail();
 onStage('config-containers');
 if(!isDeepStrictEqual(config.containers,[{class_name:'Pds',scheduling_policy:'durable_object',images:{pds:{image}}}]))throw fail();
 onStage('config-routes');
 const patterns=['pds.crate.social/*','admin.crate.social/*','*.crate.social/.well-known/atproto-did'];
 if(config.routes?.length!==3||new Set(config.routes.map(r=>r.pattern)).size!==3||config.routes.some(r=>!patterns.includes(r.pattern)||r.zone_name!=='crate.social'||Object.keys(r).some(k=>!['pattern','zone_name'].includes(k))))throw fail();
 onStage('config-durable-objects');
 if(!isDeepStrictEqual(config.durable_objects,{bindings:[{name:'PDS',class_name:'Pds'}]}))throw fail();
 onStage('config-migrations');
 if(!isDeepStrictEqual(config.migrations,[{tag:'v1',new_sqlite_classes:['Pds']}]))throw fail();
 onStage('config-observability');
 if(config.observability!==undefined&&!isDeepStrictEqual(config.observability,{enabled:false}))throw fail();
}

// Mirror preparation's image replacement without credentials or provider imports.
// Preserve every other field so the same strict validator sees all drift.
export function projectDeploymentShape(config,{onStage=()=>{}}={}){
 onStage('config-containers');
 const image=configCandidateImage(config.account_id);
 if(config.containers?.length!==1||!config.containers[0].images?.pds||Object.keys(config.containers[0].images).length!==1)throw fail();
 const projected={...config,main:'src/index.ts',containers:[{...config.containers[0],images:{pds:{image}}}]};
 validateDeploymentShape(projected,{image,onStage});return projected;
}

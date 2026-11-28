// Pure deployment-shape predicates shared by config-only and staging. No IO.
import {isDeepStrictEqual} from 'node:util';
export const CONFIG_SHAPE_CATEGORIES=Object.freeze(['config-allowed-fields','config-compatibility','config-containers','config-container-account-image','config-container-input','config-container-image-map','config-container-core','config-container-known-settings','config-container-unknown-fields','config-routes','config-durable-objects','config-migrations','config-observability']);
export const OFF_CONFIG_CANDIDATE='sha256:ea8627d4e368ca3bd3eafaf8c24765fa3db00c6f0c182853c4feda6bac47a488';
const fail=()=>new Error('OFF deployment shape refused');
// Recognized for Durable Object-managed containers by pinned Wrangler 4.158.0.
// Generic schema fields such as instance_type are NOT supported in this mode.
// Enumerable known settings and unknown extras still fail. Non-enumerable
// properties remain outside the original deep-equality/JSON contract.
export const KNOWN_CONTAINER_SETTINGS=Object.freeze(['name','observability','ssh','authorized_keys','unsafe']);
function containerInput(config,onStage){
 onStage('config-container-input');
 if(!Array.isArray(config.containers)||config.containers.length!==1||!config.containers[0]||typeof config.containers[0]!=='object'||Array.isArray(config.containers[0]))throw fail();
 return config.containers[0];
}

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
 const container=containerInput(config,onStage);
 onStage('config-container-core');
 if(container.class_name!=='Pds'||container.scheduling_policy!=='durable_object')throw fail();
 onStage('config-container-image-map');
 if(!isDeepStrictEqual(container.images,{pds:{image}}))throw fail();
 const extras=Reflect.ownKeys(container).filter(key=>Object.prototype.propertyIsEnumerable.call(container,key)&&
  (typeof key!=='string'||!['class_name','scheduling_policy','images'].includes(key)));
 onStage('config-container-unknown-fields');
 if(extras.some(key=>typeof key!=='string'||!KNOWN_CONTAINER_SETTINGS.includes(key)))throw fail();
 onStage('config-container-known-settings');
 if(extras.length)throw fail();
 // Retain the original deep-equality predicate and fallback diagnostic.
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
 onStage('config-container-account-image');
 const image=configCandidateImage(config.account_id);
 const container=containerInput(config,onStage);
 onStage('config-container-image-map');
 if(!container.images?.pds||Object.keys(container.images).length!==1)throw fail();
 const projected={...config,main:'src/index.ts',containers:[{...config.containers[0],images:{pds:{image}}}]};
 validateDeploymentShape(projected,{image,onStage});return projected;
}

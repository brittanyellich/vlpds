// Pure shared protected-config predicates. No IO or provider imports.
export const OFF_CONFIG_CATEGORIES=Object.freeze(['protected-json','protected-variable-policy','protected-agent-off-keys','protected-agent-off-enabled','protected-agent-off-runtime']);
const fail=()=>new Error('OFF staging gate refused; reconcile read-only, do not replay');
export function checkProtectedOffConfig(bytes,{onStage=()=>{}}={}){
 onStage('protected-json');const original=JSON.parse(bytes);
 onStage('protected-variable-policy');
 if(original.keep_vars===true)throw fail();
 onStage('protected-agent-off-keys');const agent=Object.entries(original.vars??{}).filter(([k])=>k.startsWith('AGENT_A2A_'));
 if(agent.length!==2)throw fail();
 onStage('protected-agent-off-enabled');
 if(!agent.some(([k,v])=>k==='AGENT_A2A_ENABLED'&&v==='false'))throw fail();
 onStage('protected-agent-off-runtime');
 if(!agent.some(([k,v])=>k==='AGENT_A2A_RUNTIME'&&v==='native-profile-v1'))throw fail();
}

// Only the two explicit workflow variables may fill absent OFF keys. Never
// overwrite protected policy or discard unrelated configuration fields.
export function effectiveOffConfig(bytes,env={},options={}){
 const enabled=env.AGENT_A2A_ENABLED,runtime=env.AGENT_A2A_RUNTIME;
 if(enabled===undefined&&runtime===undefined){checkProtectedOffConfig(bytes,options);return bytes;}
 const mark=options.onStage??(()=>{});
 mark('protected-json');const config=JSON.parse(bytes);
 if(!config||typeof config!=='object'||Array.isArray(config)||
    (config.vars!==undefined&&(!config.vars||typeof config.vars!=='object'||Array.isArray(config.vars))))throw fail();
 mark('protected-agent-off-enabled');if(enabled!=='false')throw fail();
 mark('protected-agent-off-runtime');if(runtime!=='native-profile-v1')throw fail();
 const expected={AGENT_A2A_ENABLED:enabled,AGENT_A2A_RUNTIME:runtime};
 mark('protected-agent-off-keys');
 for(const [key,value] of Object.entries(config.vars??{})){
  if(key.startsWith('AGENT_A2A_')&&(!Object.hasOwn(expected,key)||value!==expected[key]))throw fail();
 }
 config.vars={...config.vars,...expected};
 const effective=JSON.stringify(config);checkProtectedOffConfig(effective,options);return effective;
}

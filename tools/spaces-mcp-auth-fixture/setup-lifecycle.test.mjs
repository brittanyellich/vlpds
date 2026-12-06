import assert from "node:assert/strict";
import { test } from "node:test";
import { registerHooks } from "node:module";
import { pathToFileURL } from "node:url";
import { createHash } from "node:crypto";

registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === "./provider.mjs" && process.env.EXP711_OAUTH_PROVIDER) {
      return { url: pathToFileURL(process.env.EXP711_OAUTH_PROVIDER).href, shortCircuit: true };
    }
    return specifier === "cloudflare:workers"
      ? { url: "data:text/javascript,export class DurableObject{};export class WorkerEntrypoint{}", shortCircuit: true }
      : nextResolve(specifier, context);
  },
});
const { default: worker, PreviewIssuerStorage } = await import("./worker.mjs");
const origin = "https://mcp-preview.crate.social";
const pds = "https://pds-mcp-preview.crate.social";
const resource = origin + "/mcp/v1";
const owner = "did:plc:abcdefghijklmnopqrstuvwx";
const callback = "http://127.0.0.1:31987/callback";

async function fixture() {
  const maps = new Map();
  const grants = new Map();
  const dispatched = [];
  const controls = { loseApproval: false, loseDelete: false };
  const key = await crypto.subtle.generateKey({name:"ECDSA",namedCurve:"P-256"}, true, ["sign","verify"]);
  const jwk = await crypto.subtle.exportKey("jwk", key.privateKey);
  const env = {
    ORIGIN:origin, OWNER_PDS_ORIGIN:pds, SPACES_URL:"http://preview.invalid:2584/mcp/v1",
    PREVIEW_MODE:"isolated", MCP_RESOURCE_PATH:"/mcp/v1", MCP_SETUP:"true",
    ENROLLMENT_RELAY:"true", ATPROTO_SIGN_IN:"true", BINDINGS:"{}", BRIDGE_TOKEN:"local-test-bridge-secret",
    SIGNER:JSON.stringify({jwk,iss:owner,aud:"did:web:pds-mcp-preview.crate.social",method:"vlpds.agent.dispatch"}),
    OWNER_PDS:{fetch:()=>assert.fail("Unexpected legacy login")},
    ISSUER_STORAGE:{getByName(name) {
      if (!maps.has(name)) maps.set(name, new Map());
      const data = maps.get(name);
      return {
        async putConsent(phase,id,value) { data.set(phase+id,value); return true; },
        async takeConsent(phase,id) { const value = data.get(phase+id); data.delete(phase+id); return value; },
        async get(key,options) {
          const value = data.get(key);
          return value === undefined ? null : ((typeof options === "string" ? options : options?.type) === "json" ? JSON.parse(value) : value);
        },
        async put(key,value) { data.set(key,value); },
        async delete(key) {
          if (key.startsWith("grant:")) {
            if (controls.loseDelete) { controls.loseDelete = false; throw Error("issuer deletion interrupted"); }
            const grant = JSON.parse(data.get(key) ?? "null");
            if (grant?.metadata?.purpose === "setup") grants.set(grant.id, false);
          }
          data.delete(key);
        },
        async list({prefix=""}={}) {
          return {keys:[...data.keys()].filter(key=>key.startsWith(prefix)).map(name=>({name})),list_complete:true};
        },
      };
    }},
    SPACES:{async fetch(url,req) {
      if (url.pathname === "/xrpc/vlpds.agent.setupDispatch") {
        const token = req.headers.get("Authorization").slice(7);
        const [header,payload,signature] = token.split(".");
        assert.ok(await crypto.subtle.verify({name:"ECDSA",hash:"SHA-256"},key.publicKey,Buffer.from(signature,"base64url"),Buffer.from(header+"."+payload)));
        const claims = JSON.parse(Buffer.from(payload,"base64url"));
        assert.equal(claims.resource,resource);
        assert.equal(claims.issuer,origin);
        assert.equal(claims.owner,owner);
        assert.equal(claims.purpose,"setup");
        assert.equal(claims.lxm,"vlpds.agent.setupDispatch");
        const approved = grants.get(claims.grant);
        if (!approved) return new Response(null,{status:401});
        assert.deepEqual(approved,{clientId:claims.client,grantId:claims.grant,correlation:claims.correlation});
        const raw = Buffer.from(req.body);
        assert.equal(claims.body_sha256,createHash("sha256").update(raw).digest("hex"));
        dispatched.push(claims);
        const rpc = JSON.parse(raw);
        return Response.json({jsonrpc:"2.0",id:rpc.id,result:{structuredContent:{status:"awaitingSpaceConsent"}}});
      }
      assert.equal(url.pathname,"/internal/agent-grant-recovery");
      const {operation,...evidence} = JSON.parse(req.body);
      switch (operation) {
        case "setup-login-start": return Response.json({state:"login-fixture",context:"fixture",authorizationUrl:pds+"/oauth/authorize"});
        case "login-finish": return Response.json({session:"setup-session"});
        case "setup-owner": return Response.json({did:owner});
        case "setup-inspect": return grants.get(evidence.grantId) ? Response.json({approved:true}) : new Response(null,{status:404});
        case "setup-approve":
          grants.set(evidence.grantId,evidence);
          if (controls.loseApproval) throw Error("approval response lost after commit");
          return new Response(null,{status:204});
        case "setup-revoke":
          grants.set(evidence.grantId,false);
          return new Response(null,{status:204});
        default: assert.fail("Unexpected private operation: "+operation);
      }
    }},
  };
  const send = (path, options) => worker.fetch(new Request(origin+path,options),env,{});
  const form = (path,fields,source=origin) => send(path,{method:"POST",headers:{Origin:source},body:new URLSearchParams(fields)});
  const input = (html,name) => {
    const value = html.match(new RegExp('name="'+name+'" value="([^"]+)"'))?.[1];
    assert.ok(value,name+" missing");
    return value;
  };
  async function authorize() {
    const registered = await send("/register",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({
      client_name:"Proposal fixture <client>",redirect_uris:[callback],token_endpoint_auth_method:"none",
      grant_types:["authorization_code","refresh_token"],
    })});
    assert.equal(registered.status,201);
    const {client_id} = await registered.json();
    const verifier = "s".repeat(43);
    const query = new URLSearchParams({client_id,redirect_uri:callback,response_type:"code",resource,
      scope:"mcp:setup offline_access",state:"fixture",code_challenge_method:"S256",
      code_challenge:createHash("sha256").update(verifier).digest("base64url")});
    const start = await send("/authorize?"+query);
    assert.equal(start.status,200);
    assert.equal((await form("/authorize",{consent:input(await start.text(),"consent"),handle:"fixture.test"})).status,303);
    const review = await form("/spaces-callback",{issuer:pds,state:"login-fixture",code:"fixture-code"},pds);
    assert.equal(review.status,200);
    const csp = review.headers.get("Content-Security-Policy");
    assert.ok(csp.includes("form-action 'self' " + new URL(callback).origin + ";"));
    assert.ok(!csp.includes(pds));
    const html = await review.text();
    assert.ok(html.includes("Proposal fixture &lt;client&gt;"));
    assert.ok(html.includes(client_id));
    assert.ok(html.includes(resource));
    const complete = await form("/authorize",{consent:input(html,"consent")});
    return {complete, client_id, verifier};
  }
  async function token(fields) {
    return send("/oauth/token",{method:"POST",body:new URLSearchParams({...fields,resource})});
  }
  const rpc = (access,method,params,id=1) => send("/mcp/v1",{method:"POST",headers:{
    Authorization:"Bearer "+access, "Content-Type":"application/json",Accept:"application/json, text/event-stream",
  },body:JSON.stringify({jsonrpc:"2.0",id:id === null ? undefined : id,method,params})});
  async function revoke() {
    assert.equal((await form("/grants",{handle:"fixture.test",setup:"1"})).status,303);
    const page = await form("/spaces-callback",{issuer:pds,state:"login-fixture",code:"fixture-code"},pds);
    assert.equal(page.status,200);
    const html = await page.text();
    return form("/grants",{manage:input(html,"manage"),grant:"0"});
  }
  return {authorize,token,rpc,revoke,dispatched,grants,controls};
}

test("authenticated setup lifecycle and retry after issuer cleanup failure", async () => {
  const f = await fixture();
  const {complete,client_id,verifier} = await f.authorize();
  assert.equal(complete.status,303);
  const code = new URL(complete.headers.get("Location")).searchParams.get("code");
  const exchange = await f.token({grant_type:"authorization_code",client_id,code,code_verifier:verifier,redirect_uri:callback});
  assert.equal(exchange.status,200);
  const {access_token,refresh_token} = await exchange.json();
  assert.equal((await f.rpc(access_token,"initialize",{protocolVersion:"2025-06-18"})).status,200);
  assert.equal((await f.rpc(access_token,"notifications/initialized",{},null)).status,202);
  const tools = await (await f.rpc(access_token,"tools/list",{})).json();
  assert.deepEqual(tools.result.tools.map(tool=>tool.name),["spaces_chat_propose_room"]);
  assert.equal((await f.rpc(access_token,"tools/call",{name:"spaces_chat_history",arguments:{}})).status,403);
  const proposal = {name:"spaces_chat_propose_room",arguments:{operationId:"retry1",title:"Disposable",agents:[owner]}};
  assert.equal((await f.rpc(access_token,"tools/call",proposal)).status,200);
  assert.equal((await f.rpc(access_token,"tools/call",proposal)).status,200);
  assert.equal(f.dispatched.length,2);
  assert.notEqual(f.dispatched[0].jti,f.dispatched[1].jti);
  f.controls.loseDelete = true;
  assert.equal((await f.revoke()).status,503);
  assert.equal((await f.rpc(access_token,"tools/call",proposal)).status,401);
  assert.equal((await f.revoke()).status,200);
  assert.equal((await f.rpc(access_token,"tools/list",{})).status,401);
  assert.equal((await f.token({client_id,grant_type:"refresh_token",refresh_token})).status,400);
});

test("lost approval response never releases a code and revokes staged grant", async () => {
  const f=await fixture();
  f.controls.loseApproval=true;
  const {complete}=await f.authorize();
  assert.equal(complete.status,503);
  assert.equal(complete.headers.get("Location"),null);
  assert.deepEqual([...f.grants.values()],[false]);
});

test("Chat issuer exact private closure preserves a second connector for the same owner", async () => {
  const userId = Buffer.from(owner).toString("base64url");
  const clientId = "https://client.example/chat";
  const grantKey = `grant:${userId}:chat-grant`;
  const rows = new Map([[grantKey, { value: JSON.stringify({
    id: "chat-grant", userId, clientId, resource,
    metadata: { ownerDid: owner, clientId, approval: "approval", correlation: "correlation" },
  }) }]]);
  const peerClientId = "https://peer.example/chat";
  const peerKey = `grant:${userId}:peer-chat-grant`;
  const peerRow = { value: JSON.stringify({
    id: "peer-chat-grant", userId, clientId: peerClientId, resource,
    metadata: { ownerDid: owner, clientId: peerClientId, approval: "peer-approval", correlation: "peer-correlation" },
  }) };
  rows.set(peerKey, peerRow);
  const expected = { operation: "issuer-revoked", owner, clientId,
    grantId: "chat-grant", approval: "approval", correlation: "correlation" };
  let status = 503;
  const issuer = new PreviewIssuerStorage();
  const storage = {
    get: async (key) => rows.get(key),
    put: async (key, value) => rows.set(key, value),
    delete: async (key) => rows.delete(key),
    list: async ({ prefix }) => new Map([...rows].filter(([key]) => key.startsWith(prefix))),
    transaction: async (callback) => callback(storage),
    getAlarm: async () => null,
    setAlarm: async () => {},
  };
  issuer.ctx = { storage, blockConcurrencyWhile: async (callback) => callback() };
  issuer.env = {
    ORIGIN: origin, MCP_RESOURCE_PATH: "/mcp/v1", BINDINGS: "{}",
    BRIDGE_TOKEN: "fixture", SPACES_URL: pds,
    SPACES: { async fetch(url, request) {
      assert.equal(url.pathname, "/internal/agent-grant-recovery");
      assert.deepEqual(JSON.parse(request.body), expected);
      assert.ok(rows.has(grantKey));
      return new Response(null, { status });
    } },
  };
  await assert.rejects(issuer.delete(grantKey), /revocation is pending/);
  assert.ok(rows.has(grantKey));
  assert.equal(rows.size, 3);
  assert.equal(rows.get(peerKey), peerRow);
  status = 204;
  await issuer.flushRevocations();
  assert.deepEqual([...rows], [[peerKey, peerRow]]);
  await issuer.delete(grantKey);
  assert.deepEqual([...rows], [[peerKey, peerRow]]);
});

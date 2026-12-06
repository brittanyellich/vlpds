import assert from 'node:assert/strict';
import { registerHooks } from 'node:module';
import { pathToFileURL } from "node:url";
registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === "./provider.mjs" && process.env.EXP711_OAUTH_PROVIDER) {
      return { url: pathToFileURL(process.env.EXP711_OAUTH_PROVIDER).href, shortCircuit: true };
    }
    if (specifier !== 'cloudflare:workers') return nextResolve(specifier, context);
    return { url: 'data:text/javascript,export class DurableObject{};export class WorkerEntrypoint{};', shortCircuit: true };
  },
});
const {default: worker} = await import('./worker.mjs');
const origin = 'https://mcp-preview.crate.social';
const env = {
  ORIGIN: origin, MCP_RESOURCE_PATH:'/mcp/v1', PREVIEW_MODE:'isolated',
  OWNER_PDS_ORIGIN:'https://pds-mcp-preview.crate.social', ENROLLMENT_RELAY:'true', ATPROTO_SIGN_IN:'true',
  SPACES_URL:'http://exp711-private.invalid:2584/mcp/v1',
  BRIDGE_TOKEN:'synthetic-local-fixture-value-only', SIGNER:'{}', BINDINGS:'{}',
  ISSUER_STORAGE:{getByName: () => ({})},
  OWNER_PDS:{fetch: () => assert.fail('Discovery touched owner service')},
  SPACES:{fetch: () => assert.fail('Discovery touched private services')},
};
const resource = await worker.fetch(new Request(origin+'/.well-known/oauth-protected-resource/mcp/v1'), env, {});
assert.equal(resource.status, 200);
const meta = await resource.json();
assert.equal(meta.resource, origin+'/mcp/v1');
assert.deepEqual(meta.authorization_servers, [origin]);
const discovery = await worker.fetch(new Request(origin+'/.well-known/oauth-authorization-server'), env, {});
assert.equal(discovery.status, 200);
assert.equal((await discovery.json()).issuer, origin);
for (const path of ['/mcp','/.well-known/oauth-protected-resource']) {
  assert.equal((await worker.fetch(new Request(origin+path), env, {})).status,404);
}
const protectedRoute = await worker.fetch(new Request(origin+'/mcp/v1'),env,{});
assert.equal(protectedRoute.status,401);
assert.ok(protectedRoute.headers.get('www-authenticate')?.includes('/.well-known/oauth-protected-resource/mcp/v1'));
console.log('Preview issuer and exact v1 resource passed discovery; legacy paths are absent and unauthenticated v1 returns 401.');
const metaPath = '/.well-known/oauth-protected-resource/mcp/v1';
assert.equal((await worker.fetch(new Request(origin+metaPath), {...env, OWNER_PDS_ORIGIN:'https://pds.crate.social'}, {})).status,503);
const unknown = 'https://example.net';
assert.equal((await worker.fetch(new Request(unknown+metaPath), {...env, ORIGIN:unknown}, {})).status,503);
console.log('Wrong PDS origin and unrelated issuer both rejected.');
const setupDiscovery = await worker.fetch(new Request(origin+'/.well-known/oauth-authorization-server'), {...env,MCP_SETUP:'true'}, {});
assert.ok((await setupDiscovery.json()).scopes_supported.includes('mcp:setup'));
assert.ok(!(await (await worker.fetch(new Request(origin+'/.well-known/oauth-authorization-server'),env,{})).json()).scopes_supported.includes('mcp:setup'));
console.log('Setup scope advertised only when the isolated versioned feature is enabled.');

const production = 'https://chat.crate.social';
const { OWNER_PDS: legacyOwnerService, ...nativeEnv } = env;
const productionEnv = {
  ...nativeEnv,
  ORIGIN: production,
  OWNER_PDS_ORIGIN: 'https://pds.crate.social',
  MCP_SETUP: 'true',
};
const productionMetadata = await worker.fetch(new Request(production+metaPath), productionEnv, {});
assert.equal(productionMetadata.status, 200);
assert.equal((await productionMetadata.json()).resource, production+'/mcp/v1');
const productionIssuer = await worker.fetch(new Request(production+'/.well-known/oauth-authorization-server'), productionEnv, {});
assert.equal(productionIssuer.status, 200);
assert.ok(!(await productionIssuer.json()).scopes_supported.includes('mcp:setup'));
for (const invalid of [
  { ATPROTO_SIGN_IN: 'false', OWNER_PDS: legacyOwnerService },
  { OWNER_PDS_ORIGIN: env.OWNER_PDS_ORIGIN },
  { MCP_RESOURCE_PATH: '/mcp' },
]) {
  const rejected = await worker.fetch(new Request(production+metaPath), {...productionEnv,...invalid}, {});
  assert.equal(rejected.status, 503);
}
console.log('Production v1 requires native sign-in, exact owner PDS, and setup stays disabled.');

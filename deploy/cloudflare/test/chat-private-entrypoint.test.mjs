import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";
import { stripTypeScriptTypes } from "node:module";
import { test } from "node:test";

const source = readFileSync(new URL("../src/index.ts", import.meta.url), "utf8")
  .replace('import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";',
    "class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } } class WorkerEntrypoint extends DurableObject {}")
  .replaceAll(/from "\.\/(.*?)"/g, (_, path) => `from "${new URL("../src/" + path, import.meta.url).href}"`);
const { ChatDispatch, Pds, default: publicWorker } = await import(
  "data:text/javascript;base64," + Buffer.from(stripTypeScriptTypes(source, { mode: "strip" })).toString("base64")
);

test("entrypoint calls the existing DO and the private listener only when enabled", async () => {
  const calls = [];
  let readiness = 503;
  const ctx = {
    storage: { setAlarm: async () => {} },
    blockConcurrencyWhile: fn => fn(),
    container: {
      running: true,
      setInactivityTimeout: async () => {},
      getTcpPort(port) {
        if (port === 2583) return { fetch: async url => {
          assert.equal(url, "http://container/xrpc/_health");
          if (readiness === null) throw new Error("container unavailable");
          return new Response(null, { status: readiness });
        } };
        assert.equal(port, 2584);
        return { fetch: async request => {
          calls.push(new URL(request.url).pathname);
          return new Response(await request.text());
        } };
      },
    },
  };
  const env = { CHAT_PRIVATE_ENABLED: "true", ENABLED: "true", PUBLIC_HOST: "pds.crate.social", HANDLE_DOMAIN: "crate.social" };
  const pds = new Pds(ctx, env);
  env.PDS = { getByName(name) { assert.equal(name, "crate-pds-single"); return pds; } };
  const entry = new ChatDispatch({}, env);
  for (const path of ["/internal/agent-grant-recovery", "/xrpc/vlpds.agent.dispatch"]) {
    const init = { method: "POST", body: "{}", headers: { authorization: "Bearer fixture" } };
    const privateUrl = "http://chat-dispatch.internal:2584" + path;
    for (const unavailable of [503, null]) {
      readiness = unavailable;
      const before = calls.length;
      const response = await entry.fetch(new Request(privateUrl, init));
      assert.equal(response.status, 503);
      assert.equal(response.headers.get("Retry-After"), "5");
      assert.equal(calls.length, before);
    }
    readiness = 200;
    assert.equal(await (await entry.fetch(new Request(privateUrl, init))).text(), "{}");
    assert.equal((await publicWorker.fetch(new Request("https://pds.crate.social" + path, init), env)).status, 404);
    assert.equal((await pds.fetch(new Request("https://pds.crate.social" + path, init))).status, 404);
  }
  const stopped = new ChatDispatch({}, { ...env, CHAT_PRIVATE_ENABLED: "false" });
  assert.equal((await stopped.fetch(new Request("http://chat-dispatch.internal:2584/xrpc/vlpds.agent.dispatch",
    { method: "POST", headers: { authorization: "Bearer fixture" } }))).status, 404);
  assert.deepEqual(calls, ["/internal/agent-grant-recovery", "/xrpc/vlpds.agent.dispatch"]);
});

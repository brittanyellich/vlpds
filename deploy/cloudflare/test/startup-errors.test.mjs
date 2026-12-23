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

// Stands in for anything an exception might carry. It must never get out.
const SECRET = "https://user:hunter2@internal.example/?did=did:plc:private";
const boom = () => { throw new Error(SECRET); };
const OPERATOR = "did:plc:4hodhjl2kposuchzvpiviwps";
const SESSION = "a".repeat(64);
const DEPLOY_TOKEN = "b".repeat(64);
const IMAGE = "registry.example/pds@sha256:1";
const required = Object.fromEntries(["S3_BUCKET", "S3_PREFIX", "S3_ACCESS_KEY", "S3_SECRET_KEY", "JWT_SECRET", "ADMIN_TOKEN", "INTERNAL_TOKEN",
  "KEK", "PLC_ROTATION_KEY_HEX", "PLC_RECOVERY_DID_KEY", "EMAIL_FROM_ADDRESS", "EMAIL_API_URL", "EMAIL_API_TOKEN"].map((name) => [name, "fixture"]));

function world({ container = {}, storage = {}, env = {}, attached = true, upstream = () => new Response("done"), stub } = {}) {
  const sent = [];
  let starts = 0;
  const ctx = {
    storage: {
      setAlarm: async () => {},
      get: async (key) => key === `session:${SESSION}` ? { value: OPERATOR, expires: Date.now() + 60_000 } : undefined,
      ...storage,
    },
    blockConcurrencyWhile: (fn) => fn(),
    container: {
      running: true,
      images: { pds: IMAGE },
      start() { starts++; this.running = true; },
      signal() { this.running = false; },
      monitor: async () => {},
      setInactivityTimeout: async () => {},
      getTcpPort: (port) => ({
        fetch: async (request) => {
          if (request === "http://container/xrpc/_health") return new Response("ok");
          sent.push({ port, method: request.method, body: await request.text() });
          return upstream();
        },
      }),
      ...container,
    },
  };
  if (!attached) ctx.container = undefined;
  const bindings = {
    ...required, ENABLED: "true", CHAT_PRIVATE_ENABLED: "true", CHAT_PROFILE: "fixture", CHAT_BRIDGE_TOKEN: "fixture",
    PUBLIC_HOST: "pds.crate.social", HANDLE_DOMAIN: "crate.social", CF_ACCOUNT_ID: "c".repeat(32),
    ADMIN_HOST: "admin.crate.social", OPERATOR_DID: OPERATOR, DEPLOY_TOKEN, ...env,
  };
  const pds = new Pds(ctx, bindings);
  bindings.PDS = { getByName: () => stub ?? pds };
  return { sent, starts: () => starts, bindings };
}

const paths = {
  public: (w) => publicWorker.fetch(new Request("https://pds.crate.social/xrpc/com.atproto.repo.createRecord", { method: "POST", body: "write" }), w.bindings),
  gateway: (w) => publicWorker.fetch(new Request("https://admin.crate.social/xrpc/com.atproto.server.createInviteCode", {
    method: "POST", body: "write",
    headers: { cookie: `__Host-crate-operator=${SESSION}`, origin: "https://admin.crate.social", "sec-fetch-site": "same-origin" },
  }), w.bindings),
  chat: (w) => new ChatDispatch({}, w.bindings).fetch(new Request("http://chat-dispatch.internal:2584/xrpc/vlpds.agent.dispatch", {
    method: "POST", body: "write", headers: { authorization: "Bearer fixture" },
  })),
};
const deploy = (action, method) => (w) => publicWorker.fetch(new Request(`https://admin.crate.social/_deploy/${action}`, {
  method, headers: { authorization: `Bearer ${DEPLOY_TOKEN}`, "x-deploy-image": IMAGE },
}), w.bindings);

const restart = deploy("restart", "POST");

/** Collect everything logged from here on. */
function capture(t) {
  const lines = [];
  for (const level of ["log", "info", "warn", "error", "debug"]) t.mock.method(console, level, (...args) => {
    // Node's own notice about how this file loads the Worker.
    if (!String(args[0]).includes("ExperimentalWarning: stripTypeScriptTypes")) lines.push(args);
  });
  return lines;
}

/** Run a request and return what the caller and the logs saw, after checking nothing leaked. */
async function run(t, path, w) {
  const lines = capture(t);
  const response = await path(w);
  t.mock.restoreAll();
  const body = await response.text();
  const seen = JSON.stringify([lines, body, [...response.headers]]);
  for (const part of ["hunter2", "internal.example", "did:plc", "fixture", "crate.social"]) assert.ok(!seen.includes(part), `${part} leaked: ${seen}`);
  return { status: response.status, body, retryAfter: response.headers.get("retry-after"), headers: response.headers, logs: lines.map(([line]) => JSON.parse(line)) };
}
const logged = (failure) => [{ event: "pds_request_failed", failure }];

for (const [name, path] of Object.entries(paths)) {
  const temporary = {
    "container start": { container: { running: false, start: boom } },
    "inactivity timer": { container: { running: false, setInactivityTimeout: async () => boom() } },
    "alarm storage": { storage: { setAlarm: async () => boom() } },
  };
  for (const [step, options] of Object.entries(temporary)) {
    test(`${name}: a temporary ${step} failure asks the caller to retry, and sends nothing`, async (t) => {
      const w = world(options);
      const result = await run(t, path, w);
      assert.deepEqual([result.status, result.body, result.retryAfter], [503, "PDS starting", "5"]);
      assert.deepEqual(result.logs, logged("startup"));
      assert.deepEqual(w.sent, []);
    });
  }

  const misconfigured = {
    "missing container": { attached: false },
    "missing value": { env: { KEK: "" }, container: { running: false } },
    "bad account ID": { env: { CF_ACCOUNT_ID: "nope" }, container: { running: false } },
    "bad vault setting": { env: { MCP_VAULT_FEATURE: "nope" }, container: { running: false } },
  };
  for (const [problem, options] of Object.entries(misconfigured)) {
    test(`${name}: a ${problem} is a configuration error with no retry`, async (t) => {
      const w = world(options);
      const result = await run(t, path, w);
      assert.deepEqual([result.status, result.body, result.retryAfter], [500, "PDS configuration error", null]);
      assert.deepEqual(result.logs, logged("configuration"));
      assert.equal(w.starts(), 0);
      assert.deepEqual(w.sent, []);
    });
  }

  test(`${name}: a working request passes through once and logs nothing`, async (t) => {
    const w = world({ upstream: () => new Response("teapot", { status: 418, headers: { "retry-after": "9" } }) });
    const result = await run(t, path, w);
    assert.deepEqual([result.status, result.body, result.retryAfter, result.logs], [418, "teapot", "9", []]);
    assert.equal(w.sent.length, 1);
  });
}

for (const [name, path] of Object.entries({ public: paths.public, gateway: paths.gateway })) {
  test(`${name}: a write that fails after it was sent is sent once and never called safe to retry`, async (t) => {
    const w = world({ upstream: boom });
    const result = await run(t, path, w);
    assert.equal(result.status, 502);
    assert.equal(result.retryAfter, null);
    assert.equal(result.body, "Connection to the PDS failed. The request may have completed.");
    assert.deepEqual(result.logs, logged("container"));
    assert.deepEqual(w.sent, [{ port: 2583, method: "POST", body: "write" }]);
  });

  test(`${name}: a failed call to the Durable Object is made once and never called safe to retry`, async (t) => {
    let calls = 0;
    const fail = async () => { calls++; boom(); };
    const result = await run(t, path, world({ stub: { fetch: fail, chatDispatch: fail } }));
    assert.deepEqual([result.status, result.retryAfter], [502, null]);
    assert.deepEqual(result.logs, logged("object"));
    assert.equal(calls, 1);
  });
}

// The chat caller's retry behaviour is unknown, so these still throw rather than return a 502.
test("chat: a write that fails after it was sent still throws, is sent once and logs nothing", async (t) => {
  const w = world({ upstream: boom });
  const lines = capture(t);
  await assert.rejects(paths.chat(w), { message: SECRET });
  assert.deepEqual(w.sent, [{ port: 2584, method: "POST", body: "write" }]);
  assert.deepEqual(lines, []);
});

test("chat: a failed call to the Durable Object still throws, is made once and logs nothing", async (t) => {
  let calls = 0;
  const w = world({ stub: { chatDispatch: async () => { calls++; boom(); } } });
  const lines = capture(t);
  await assert.rejects(paths.chat(w), { message: SECRET });
  assert.equal(calls, 1);
  assert.deepEqual(lines, []);
});

test("gateway failures keep the operator site's security headers", async (t) => {
  for (const options of [{ upstream: boom }, { stub: { fetch: async () => boom() } }]) {
    const { headers } = await run(t, paths.gateway, world(options));
    assert.equal(headers.get("cache-control"), "no-store");
    assert.equal(headers.get("x-frame-options"), "DENY");
  }
});

test("a restart whose new container doesn't start is reported without inviting a repeat", async (t) => {
  let starts = 0;
  const failed = await run(t, restart, world({ container: { start() { starts++; boom(); } } }));
  assert.deepEqual([failed.status, failed.body, failed.retryAfter], [503, "PDS start was not confirmed", null]);
  assert.deepEqual(failed.logs, logged("startup"));
  assert.equal(starts, 1);
  for (const [action, options] of [[restart, { env: { KEK: "" } }], [restart, { attached: false }], [deploy("status", "GET"), { attached: false }]]) {
    const misconfigured = await run(t, action, world(options));
    assert.deepEqual([misconfigured.status, misconfigured.retryAfter], [500, null]);
    assert.equal(misconfigured.headers.get("cache-control"), "no-store");
    assert.deepEqual(misconfigured.logs, logged("configuration"));
  }
});

test("a deploy status check that can't inspect the container is handled, not thrown", async (t) => {
  let inspections = 0;
  const result = await run(t, deploy("status", "GET"), world({ container: { inspect: async () => { inspections++; boom(); } } }));
  assert.deepEqual([result.status, result.retryAfter], [502, null]);
  assert.equal(result.headers.get("cache-control"), "no-store");
  assert.deepEqual(result.logs, logged("object"));
  assert.equal(inspections, 1);
});

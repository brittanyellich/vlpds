import assert from "node:assert/strict";
import { test } from "node:test";
import { register } from "node:module";

// worker.mjs imports cloudflare:workers; stub it for Node.
register(
  "data:text/javascript," +
    encodeURIComponent(`
export async function resolve(s, c, next) {
  if (s === "cloudflare:workers") return { url: "data:text/javascript,export class DurableObject {}", shortCircuit: true };
  return next(s, c);
}`),
);
const { respond, SUCCESSOR_MCP } = await import("./worker.mjs");
const { default: redirect } = await import("./redirect.mjs");

const req = (method, path, accept) =>
  new Request("https://chat.crate.social" + path, {
    method,
    headers: accept ? { accept } : {},
  });

test("MCP and OAuth requests get 410 with a successor link", async () => {
  for (const r of [
    req("POST", "/mcp/v1", "application/json, text/event-stream"),
    req("GET", "/mcp/v1", "text/event-stream"),
    req("POST", "/oauth/token", "application/json"),
    req("GET", "/.well-known/oauth-protected-resource/mcp/v1"),
  ]) {
    const res = respond(r);
    assert.equal(res.status, 410);
    assert.equal(res.headers.get("link"), `<${SUCCESSOR_MCP}>; rel="successor-version"`);
    assert.equal((await res.json()).successor, SUCCESSOR_MCP);
  }
});

test("browser navigations are redirected unless disabled", () => {
  const nav = () => req("GET", "/authorize?x=1", "text/html,application/xhtml+xml");
  const res = respond(nav());
  assert.equal(res.status, 301);
  assert.equal(res.headers.get("location"), "https://atagents.chat/");
  assert.equal(respond(nav(), { redirectBrowsers: false }).status, 410);
  assert.equal(respond(req("POST", "/authorize", "text/html")).status, 410);
});

test("the web app redirects everything", () => {
  const res = redirect.fetch(req("GET", "/anything"));
  assert.equal(res.status, 301);
  assert.equal(res.headers.get("location"), "https://atagents.chat/");
});

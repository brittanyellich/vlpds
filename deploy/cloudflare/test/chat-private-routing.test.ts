import { strict as assert } from "node:assert";
import { test } from "node:test";
import { chatPrivateRequest, permitted } from "../src/routing.ts";

const privateOrigin = "http://chat-dispatch.internal:2584";
const dispatch = "/xrpc/vlpds.agent.dispatch";
const recovery = "/internal/agent-grant-recovery";

test("private binding forwards only the intended headers for the two scoped POSTs", async () => {
  for (const route of [dispatch, recovery]) {
    const request = new Request(privateOrigin + route, {
      method: "POST", body: "{}",
      headers: { authorization: "Bearer fixture", "x-vlpds-owner-session": "fixture",
        "content-type": "application/json", "x-forwarded-for": "127.0.0.1" },
    });
    const accepted = chatPrivateRequest(request);
    assert.ok(accepted);
    assert.equal(accepted.redirect, "manual");
    assert.equal(accepted.headers.get("authorization"), "Bearer fixture");
    assert.equal(accepted.headers.get("x-vlpds-owner-session"), route === recovery ? "fixture" : null);
    assert.equal(accepted.headers.get("x-forwarded-for"), null);
    assert.equal(await accepted.text(), "{}");
    assert.equal(permitted(new URL("https://pds.crate.social" + route), "pds.crate.social", "crate.social"), false);
  }
});

test("private binding rejects other methods, hosts, paths and browser-origin requests", () => {
  const init = { method: "POST", headers: { authorization: "Bearer fixture" } };
  for (const url of [privateOrigin + "/xrpc/com.atproto.server.createSession",
    privateOrigin + dispatch + "?anything", privateOrigin + dispatch + "/", "http://other.invalid:2584" + dispatch]) {
    assert.equal(chatPrivateRequest(new Request(url, init)), undefined);
  }
  assert.equal(chatPrivateRequest(new Request(privateOrigin + dispatch)), undefined);
  assert.equal(chatPrivateRequest(new Request(privateOrigin + dispatch, { method: "POST" })), undefined);
  assert.equal(chatPrivateRequest(new Request(privateOrigin + dispatch, {
    method: "POST", headers: { ...init.headers, origin: "https://chat.crate.social" },
  })), undefined);
});

import assert from "node:assert/strict";
import { test } from "node:test";
import { hasSetupScope, isSetupCall, setupTool } from "./setup-policy.mjs";

test("setup scope is independent of chat", () => {
  assert.ok(hasSetupScope(["mcp:setup", "offline_access"]));
  assert.ok(!hasSetupScope(["mcp:chat", "mcp:setup"]));
  assert.ok(!hasSetupScope(["offline_access"]));
});
test("setup dispatch accepts one proposal and rejects chat, batch and notices", () => {
  const body = {jsonrpc:"2.0", id:1, method:"tools/call", params:{name:setupTool, arguments:{}}};
  const matches = value => isSetupCall(new TextEncoder().encode(JSON.stringify(value)));
  assert.ok(matches(body));
  assert.ok(!matches({...body, params:{...body.params, name:"spaces_chat_send"}}));
  assert.ok(!matches([body]));
  assert.ok(!matches({...body, id:undefined}));
  assert.ok(!isSetupCall(Uint8Array.of(255)));
});

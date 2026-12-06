// Setup consent and dispatch are intentionally disjoint from room chat.
export const setupScope = "mcp:setup";
export const setupTool = "spaces_chat_propose_room";

export function hasSetupScope(scopes) {
  return scopes.includes(setupScope) &&
    scopes.every(scope => scope === setupScope || scope === "offline_access");
}

export function isSetupCall(body) {
  try {
    const request = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(body));
    const params = request?.params;
    return request?.jsonrpc === "2.0" &&
      (typeof request.id === "string" || Number.isSafeInteger(request.id)) &&
      request.method === "tools/call" && params?.name === setupTool &&
      params.arguments !== null && typeof params.arguments === "object" &&
      !Array.isArray(params.arguments);
  } catch {
    return false;
  }
}

export function setupHandshake(body) {
  let request;
  try {
    request = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(body));
  } catch {
    return null;
  }
  if (request?.jsonrpc !== "2.0") return null;
  if (request.method === "notifications/initialized" && !Object.hasOwn(request, "id")) {
    return new Response(null, { status: 202 });
  }
  const { id } = request;
  if (typeof id !== "string" && !Number.isSafeInteger(id)) return null;
  let result;
  if (request.method === "initialize") {
    const offered = request.params?.protocolVersion;
    if (typeof offered !== "string") return null;
    const supported = ["2025-03-26", "2025-06-18", "2025-11-25"];
    result = {
      protocolVersion: supported.includes(offered) ? offered : "2025-06-18",
      capabilities: { tools: {} },
      serverInfo: { name: "Spaces Chat setup", version: "1" },
    };
  } else if (request.method === "tools/list") {
    result = { tools: [{
      name: setupTool,
      description: "Propose a private room for the signed-in owner to review.",
      inputSchema: {
        type: "object", additionalProperties: false,
        required: ["operationId", "title", "agents"],
        properties: {
          operationId: { type: "string", pattern: "^[a-z0-9]{1,64}$" },
          title: { type: "string", minLength: 1, maxLength: 128 },
          agents: { type: "array", minItems: 1, maxItems: 16, uniqueItems: true, items: { type: "string" } },
        },
      },
    }] };
  } else {
    return null;
  }
  return Response.json({ jsonrpc: "2.0", id, result }, { headers: { "Cache-Control": "no-store" } });
}

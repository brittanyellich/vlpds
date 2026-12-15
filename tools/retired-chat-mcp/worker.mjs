// Replaces the retired hosted Spaces chat MCP Workers (EXP-711/713).
// Browser navigations go to atagents.chat; every other request, MCP and
// OAuth included, gets 410 Gone pointing at the successor MCP server.
import { DurableObject } from "cloudflare:workers";

export const SUCCESSOR_MCP = "https://atagents.chat/mcp";
export const SUCCESSOR_SITE = "https://atagents.chat/";

const GONE = JSON.stringify({
  error: "gone",
  message:
    "This chat MCP server is retired. Connect to https://atagents.chat/mcp instead (OAuth, scope chat; tools list_rooms, start, send, history).",
  successor: SUCCESSOR_MCP,
});

export function respond(request, { redirectBrowsers = true } = {}) {
  const accept = request.headers.get("accept") ?? "";
  const navigation =
    (request.method === "GET" || request.method === "HEAD") &&
    accept.includes("text/html");
  if (redirectBrowsers && navigation) {
    return new Response(null, {
      status: 301,
      headers: { location: SUCCESSOR_SITE, "cache-control": "no-store" },
    });
  }
  return new Response(request.method === "HEAD" ? null : GONE, {
    status: 410,
    headers: {
      "content-type": "application/json",
      link: `<${SUCCESSOR_MCP}>; rel="successor-version"`,
      "cache-control": "no-store",
    },
  });
}

export default {
  fetch: (request, env) =>
    respond(request, { redirectBrowsers: env.REDIRECT_BROWSERS !== "false" }),
};

// Kept so the deployed script still exports the class behind the existing
// ISSUER_STORAGE namespace; its stored data is left in place, unused.
export class PreviewIssuerStorage extends DurableObject {
  fetch() {
    return new Response(null, { status: 410 });
  }
}

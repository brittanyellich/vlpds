/** Only public PDS surfaces are reachable through the public Worker. */
export const agentCardPath = "/agents/did%3Aplc%3A6tlvgafuonoighfrtpejff5m/.well-known/agent-card.json";
export const agentMessagePath = "/agents/did%3Aplc%3A6tlvgafuonoighfrtpejff5m/a2a/v1";
export function permitted(url: URL, host: string, handleDomain: string, agentEnabled = false): boolean {
  if (url.protocol !== "https:" || url.port) return false;
  if (url.hostname === host && [agentCardPath, agentMessagePath].includes(url.pathname)) {
    return agentEnabled && url.search === "";
  }
  if (url.pathname.startsWith("/agents/") || url.pathname.startsWith("/private/agent-profile/")) return false;
  // Reject encodings rather than guessing how each downstream router decodes them.
  if (url.pathname.includes("%") || url.pathname.includes("\\")) return false;
  if (url.hostname !== host) {
    const suffix = `.${handleDomain}`;
    const label = url.hostname.endsWith(suffix) ? url.hostname.slice(0, -suffix.length) : "";
    return /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)
      && url.pathname === "/.well-known/atproto-did";
  }
  const p = url.pathname;
  return !(/^\/(admin|metrics|internal|debug)(\/|$)/.test(p)
    || p.startsWith("/xrpc/vlpds.admin.")
    || p.startsWith("/xrpc/vlpds.internal.")
    || p === "/xrpc/vlpds.agent.dispatch");
}

export function forwarded(request: Request): Request {
  const headers = new Headers(request.headers);
  // Never let callers impersonate the operator or provide a forged proxy chain.
  for (const name of [...headers.keys()]) {
    if (/^(forwarded|x-forwarded-|x-real-ip|tailscale-|remote-user|cf-access-)/i.test(name)) headers.delete(name);
  }
  const ip = request.headers.get("cf-connecting-ip");
  if (ip) headers.set("x-forwarded-for", ip);
  headers.set("x-forwarded-proto", "https");
  headers.set("host", new URL(request.url).hostname);
  return new Request(request, { headers });
}

/** The private container transport accepts HTTP; public URLs remain HTTPS. */
export function containerRequest(request: Request): Request {
  const url = new URL(request.url);
  url.protocol = "http:";
  return new Request(url, request);
}

const chatDispatchOrigin = "http://chat-dispatch.internal:2584";
const chatRecoveryPath = "/internal/agent-grant-recovery";
const chatDispatchPath = "/xrpc/vlpds.agent.dispatch";

/** Request shape accepted by the binding-only Chat entrypoint. */
export function chatPrivateRequest(request: Request): Request | undefined {
  const url = new URL(request.url);
  if (url.origin !== chatDispatchOrigin || url.username || url.password || url.search || url.hash
    || request.method !== "POST" || request.headers.has("origin")
    || !request.headers.has("authorization")
    || (url.pathname !== chatRecoveryPath && url.pathname !== chatDispatchPath)) return;
  const headers = new Headers();
  for (const name of ["authorization", "content-type", "accept", "mcp-protocol-version"]) {
    const value = request.headers.get(name);
    if (value !== null) headers.set(name, value);
  }
  if (url.pathname === chatRecoveryPath) {
    const ownerSession = request.headers.get("x-vlpds-owner-session");
    if (ownerSession !== null) headers.set("x-vlpds-owner-session", ownerSession);
  }
  return new Request(request, { headers, redirect: "manual" });
}

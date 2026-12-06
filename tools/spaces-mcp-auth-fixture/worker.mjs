import { AuthorizationError, OAuthAuthorizationServer, OAuthResourceServer } from "./provider.mjs";

import { hasSetupScope, isSetupCall, setupHandshake, setupScope } from "./setup-policy.mjs";

import { DurableObject } from "cloudflare:workers";

// The loopback package gives each preview its own disposable issuer database.
export class PreviewIssuerStorage extends DurableObject {
  async putConsent(phase, id, sealed) {
    return this.ctx.blockConcurrencyWhile(async () => {
      const now = Date.now();
      const storage = this.ctx.storage;
      const prefix = consentPrefix(phase);
      const rows = await storage.list({ prefix, limit: 32 });
      const expired = [...rows].filter(([, row]) => row.expires <= now).map(([key]) => key);
      if (expired.length) await storage.delete(expired);
      const key = prefix + id;
      if (rows.size - expired.length >= 32 || (rows.has(key) && !expired.includes(key))) return false;
      const expires = now + consentLifetime;
      const alarm = await storage.getAlarm();
      if (alarm === null || alarm > expires) await storage.setAlarm(expires);
      await storage.put(key, { sealed, expires });
      return true;
    });
  }

  async alarm() {
    await this.ctx.blockConcurrencyWhile(async () => {
      const storage = this.ctx.storage;
      const now = Date.now();
      const rows = await storage.list({ prefix: browserPrefix });
      const expired = [...rows].filter(([, row]) => row.expires <= now).map(([key]) => key);
      if (expired.length) await storage.delete(expired);
      const next = Math.min(...[...rows.values()].filter((row) => row.expires > now).map((row) => row.expires));
      if (Number.isFinite(next)) await this.schedule(next);
    });
    await this.flushRevocations();
  }

  async takeConsent(phase, id) {
    const key = consentPrefix(phase) + id;
    return this.ctx.storage.transaction(async (tx) => {
      const row = await tx.get(key);
      if (!row) return null;
      await tx.delete(key);
      return row.expires > Date.now() ? row.sealed : null;
    });
  }

  async get(key, options) {
    const row = await this.ctx.storage.get(key);
    if (!row || row.expires <= Date.now()) return null;
    return (typeof options === "string" ? options : options?.type) === "json"
      ? JSON.parse(row.value) : row.value;
  }

  async put(key, value, options) {
    const expires = options?.expirationTtl ? Date.now() + options.expirationTtl * 1000 : Infinity;
    await this.ctx.storage.put(key, { value, metadata: options?.metadata, expires });
  }

  async delete(key) {
    const storage = this.ctx.storage;
    if (!this.env.BRIDGE_TOKEN || !key.startsWith("grant:")) {
      await storage.delete(key);
      return;
    }
    await this.ctx.blockConcurrencyWhile(async () => {
      const row = await storage.get(key);
      const facts = row && revocationEvidence(key, JSON.parse(row.value), this.env.ORIGIN + (this.env.MCP_RESOURCE_PATH ?? "/mcp"), this.env.BINDINGS);
      if (!facts) {
        await storage.delete(key);
        return;
      }
      await this.schedule(Date.now() + 1000);
      const pending = revocationPrefix + key;
      if (facts.purpose === "setup") {
        await storage.transaction(async (tx) => {
          await tx.put(pending, facts);
          await tx.delete(key);
        });
        return;
      }
      // A successful issuer response must follow durable Chat closure.
      // Keep an exact retry record if the private hop is unavailable.
      await storage.put(pending, { ...facts, deleteAfterClosure: true });
      if (!await this.deliverRevocation(facts)) throw new Error("Chat grant revocation is pending");
      await storage.transaction(async (tx) => {
        await tx.delete(key);
        await tx.delete(pending);
      });
    });
  }

  async schedule(when) {
    const alarm = await this.ctx.storage.getAlarm();
    if (alarm === null || alarm > when) await this.ctx.storage.setAlarm(when);
  }

  async deliverRevocation(evidence) {
    const { deleteAfterClosure: _, ...facts } = evidence;
    const result = await this.env.SPACES.fetch(new URL("/internal/agent-grant-recovery", this.env.SPACES_URL), {
      method: "POST", redirect: "manual", signal: AbortSignal.timeout(3000),
      headers: { Authorization: `Bearer ${this.env.BRIDGE_TOKEN}`, "Content-Type": "application/json" },
      body: JSON.stringify(facts.purpose === "setup"
        ? { operation: "setup-issuer-revoked", owner: facts.owner, clientId: facts.clientId,
            correlation: facts.correlation, grantId: facts.grantId }
        : { operation: "issuer-revoked", ...facts }),
    });
    return result.status === 204;
  }

  async flushRevocations() {
    const storage = this.ctx.storage;
    const rows = await storage.list({ prefix: revocationPrefix, limit: 16 });
    for (const [key, evidence] of rows) {
      try {
        if (!await this.deliverRevocation(evidence)) continue;
        await storage.transaction(async (tx) => {
          if (evidence.deleteAfterClosure) await tx.delete(key.slice(revocationPrefix.length));
          await tx.delete(key);
        });
      } catch {
        // Keep authoritative issuer evidence for the next attempt.
      }
    }
    if ((await storage.list({ prefix: revocationPrefix, limit: 1 })).size) await this.schedule(Date.now() + 10000);
  }

  async list({ prefix = "", cursor, limit = 1000 } = {}) {
    const rows = await this.ctx.storage.list({ prefix, startAfter: cursor });
    const now = Date.now();
    const keys = [...rows].filter(([, row]) => row.expires > now)
      .map(([name, row]) => ({ name, metadata: row.metadata }));
    const page = keys.slice(0, limit);
    return keys.length > page.length
      ? { keys: page, list_complete: false, cursor: page.at(-1).name }
      : { keys: page, list_complete: true };
  }
}

// Fixed, synthetic sessions stand in for completed owner authentication and consent.
// They are fixture inputs delivered over loopback exclusively.
const owners = new Map([
  ["owner-a-session", { userId: "owner-a", binding: "a-chat" }],
  ["owner-b-session", { userId: "owner-b", binding: "b-chat" }],
]);
const scope = "mcp:chat";
const consentLifetime = 120_000;
const browserPrefix = "exp711:browser:";
const consentPrefix = (phase) => `${browserPrefix}${phase}:`;
const validConsentId = (id) => typeof id === "string" && /^[A-Za-z0-9_-]{1,128}$/.test(id);

// The Worker seals the full owner session before passing it to shared storage.
function browserState(storage, bridgeToken, origin) {
  let key;
  async function encryptionKey() {
    if (!key) {
      const input = await crypto.subtle.importKey("raw", encoder.encode(bridgeToken), "HKDF", false, ["deriveKey"]);
      key = await crypto.subtle.deriveKey({
        name: "HKDF", hash: "SHA-256", salt: encoder.encode(origin), info: encoder.encode("exp711 browser consent v1"),
      }, input, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
    }
    return key;
  }
  const params = (phase, id, iv) => ({ name: "AES-GCM", iv, additionalData: encoder.encode(consentPrefix(phase) + id) });
  return {
    async put(phase, id, pending) {
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const cipher = await crypto.subtle.encrypt(params(phase, id, iv), await encryptionKey(),
        encoder.encode(JSON.stringify(pending)));
      return storage.putConsent(phase, id, { iv, cipher });
    },
    async take(phase, id) {
      if (!validConsentId(id)) return null;
      const sealed = await storage.takeConsent(phase, id);
      if (!sealed) return null;
      try {
        const clear = await crypto.subtle.decrypt(params(phase, id, sealed.iv), await encryptionKey(), sealed.cipher);
        return JSON.parse(new TextDecoder().decode(clear));
      } catch {
        return null;
      }
    },
  };
}

function escapeHtml(value) {
  const entities = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
  return String(value).replace(/[&<>"']/g, (character) => entities[character]);
}

async function consentPage(store, authorizationUrl, auth, verified, enrollmentOrigin, nativeSignIn = false) {
  const id = crypto.randomUUID();
  if (!await store.put("consent", id, { authorizationUrl, verified })) return new Response(null, { status: 503 });
  // The browser checks form-action on redirects. A participant choice can
  // go to the PDS for enrollment or directly to the registered callback.
  const destinations = new Set();
  if (enrollmentOrigin) destinations.add(new URL(enrollmentOrigin).origin);
  if (verified && (!enrollmentOrigin || (verified.participants?.length && !verified.shared))) {
    // parseAuthRequest already verified the exact callback URI against the registration.
    const callback = new URL(auth.redirectUri);
    if (["https:", "http:"].includes(callback.protocol)) destinations.add(callback.origin);
  }
  const formAction = [...destinations].map((origin) => " " + origin).join("");
  return new Response(`<!doctype html><meta charset="utf-8">
    <title>Approve disposable Spaces chat</title>
    <h1>Approve disposable Spaces chat</h1>
    ${verified ? `<p>Owner <code>${escapeHtml(verified.did)}</code></p>
    ${verified.participants?.length && !verified.shared ? "" : `<p>Agent <code>${escapeHtml(verified.binding.agent)}</code></p>`}
    ${verified.binding ? `<p>Space <code>${escapeHtml(verified.binding.space)}</code></p>` : ""}`
    : "<p>Sign in with a disposable PDS owner account to review the requested access.</p>"}
    <p>Client <code>${escapeHtml(auth.clientId)}</code></p>
    <p>Resource <code>${escapeHtml(auth.resource)}</code></p>
    <form action="/authorize" method="post">
      <input type="hidden" name="consent" value="${id}">
      ${verified?.participants?.length && !verified.shared ? `<label>Agent <select name="participant" required>
        <option value="">Select an agent</option>
        ${verified.participants.map(({ agent, space }, i) => `<option value="${i}">${escapeHtml(agent)} · ${escapeHtml(space)}</option>`).join("")}
      </select></label>` : ""}
      ${verified ? '<button>Approve access</button>'  : `<label>Owner handle <input name="handle" autocomplete="username" required></label>
      ${nativeSignIn ? "" : '<label>Password <input name="password" type="password" autocomplete="current-password" required></label>'}
      <button>Sign in</button>`}
    </form>`, { headers: {
      "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store",
      "Content-Security-Policy": `default-src 'none'; form-action 'self'${formAction}; frame-ancestors 'none'; base-uri 'none'`,
      "Referrer-Policy": "origin",
    } });
}


const revocationPrefix = "exp711:revocation:";

function revocationEvidence(key, grant, expectedResource, bindings) {
  const { id, userId, clientId, metadata, resource } = grant;
  if (resource !== expectedResource || key !== `grant:${userId}:${id}` || !metadata) return null;
  if (metadata.purpose === "setup") {
    if (!hasSetupScope(grant.scope ?? []) || typeof metadata.ownerDid !== "string" ||
        base64url(encoder.encode(metadata.ownerDid)) !== userId ||
        metadata.clientId !== clientId || !metadata.correlation) return null;
    return { purpose: "setup", owner: metadata.ownerDid, clientId, correlation: metadata.correlation, grantId: id };
  }
  const owner = metadata.ownerDid ?? JSON.parse(bindings)[userId]?.ownerDid;
  if (typeof owner !== "string" || base64url(encoder.encode(owner)) !== userId ||
      metadata.clientId !== clientId || !metadata.approval || !metadata.correlation) return null;
  return { owner, approval: metadata.approval, clientId, correlation: metadata.correlation, grantId: id };
}

const encoder = new TextEncoder();
const base64url = (bytes) => btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
const hex = (bytes) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");

async function signDispatch(signer, issuer, resource, owner, grant, body, setup, clientId) {
  const key = await crypto.subtle.importKey("jwk", signer.jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const now = Math.floor(Date.now() / 1000);
  const claims = {
    iss: signer.iss, aud: signer.aud, lxm: signer.method,
    iat: now, exp: now + 25, jti: hex(crypto.getRandomValues(new Uint8Array(16))),
    issuer, resource, owner, grant, client: clientId,
    ...(setup && { correlation: setup.correlation, purpose: "setup" }),
    body_sha256: hex(new Uint8Array(await crypto.subtle.digest("SHA-256", body))),
  };
  const header = base64url(encoder.encode(JSON.stringify({ typ: "JWT", alg: "ES256" })));
  const payload = base64url(encoder.encode(JSON.stringify(claims)));
  const input = header + "." + payload;
  const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, encoder.encode(input));
  return input + "." + base64url(new Uint8Array(signature));
}

function isHttpsOrigin(value) {
  try {
    const url = new URL(value);
    return url.protocol === "https:" && url.origin === value;
  } catch {
    return false;
  }
}

export default {
  async fetch(request, { ORIGIN: origin, SPACES, SPACES_URL, BINDINGS, BRIDGE_TOKEN, SIGNER, ISSUER_STORAGE, OWNER_PDS, OWNER_PDS_ORIGIN, PREVIEW_MODE, FIXTURE_TESTS, ENROLLMENT_RELAY, ATPROTO_SIGN_IN, MCP_RESOURCE_PATH, MCP_SETUP }, ctx) {
    const url = new URL(request.url);
    const isolated = PREVIEW_MODE === "isolated";
    const fixture = FIXTURE_TESTS === "true" && url.hostname === "127.0.0.1";
    const enrollmentRelay = isolated && ENROLLMENT_RELAY === "true";
    const nativeSignIn = enrollmentRelay && ATPROTO_SIGN_IN === "true";
    if ((!isolated && !fixture) || (isolated && (
      !BRIDGE_TOKEN || !SIGNER || (!nativeSignIn && !OWNER_PDS) || !OWNER_PDS_ORIGIN || !SPACES || !SPACES_URL || !BINDINGS
      || !isHttpsOrigin(origin)
    ))) return new Response(null, { status: 503 });
    const management = url.pathname === "/grants";
    const browserApproval = BRIDGE_TOKEN && url.pathname === "/authorize" && request.method === "POST";
    const callback = enrollmentRelay && url.pathname === "/spaces-callback";
    const ownerForm = browserApproval || (management && request.method === "POST");
    const expectedOrigin = callback ? OWNER_PDS_ORIGIN : ownerForm ? origin : null;
    if (url.origin !== origin || request.headers.get("Origin") !== expectedOrigin ||
        ((browserApproval || callback || management) && url.search)) {
      return new Response(null, { status: 403 });
    }
    const resourcePath = MCP_RESOURCE_PATH ?? "/mcp";
    const versioned = resourcePath === "/mcp/v1";
    const productionIssuer = origin === "https://chat.crate.social";
    const hostedPreviewIssuer = isolated && !fixture && origin === "https://mcp-preview.crate.social"
      && OWNER_PDS_ORIGIN === "https://pds-mcp-preview.crate.social";
    const loopbackIssuer = isolated && url.hostname === "127.0.0.1" && url.port !== "";
    if ((resourcePath !== "/mcp" && !versioned) ||
        (versioned && !productionIssuer && !loopbackIssuer && !hostedPreviewIssuer) ||
        (productionIssuer && (!versioned || !nativeSignIn || fixture || OWNER_PDS_ORIGIN !== "https://pds.crate.social"))) {
      return new Response(null, { status: 503 });
    }
    const setupEnabled = MCP_SETUP === "true" && versioned && nativeSignIn && (hostedPreviewIssuer || loopbackIssuer);
    const mcp = origin + resourcePath;
    const other = origin + "/other";
    const issuer = new OAuthAuthorizationServer({
      issuer: origin,
      resources: fixture ? [mcp, other] : [mcp],
      clientRegistrationEndpoint: "/register",
      scopesSupported: [scope, ...(setupEnabled ? [setupScope] : []), "offline_access"],
    });
    const suffix = versioned ? "-v1" : "";
    const store = browserState(ISSUER_STORAGE.getByName("preview-browser" + suffix), BRIDGE_TOKEN, origin);
    const env = { OAUTH_KV: ISSUER_STORAGE.getByName("preview-issuer" + suffix) };
    const api = issuer.getOAuthApi(env);
    const targetsMcp = (auth) => auth.resource === mcp
      || (Array.isArray(auth.resource) && auth.resource.length === 1 && auth.resource[0] === mcp);

    const recordGrant = (operation, ownerSession, evidence) => SPACES.fetch(new URL("/internal/agent-grant-recovery", SPACES_URL), {
      method: "POST",
      headers: { Authorization: `Bearer ${BRIDGE_TOKEN}`, "Content-Type": "application/json",
        ...(ownerSession && { "X-Vlpds-Owner-Session": ownerSession }) },
      body: JSON.stringify({ operation, ...evidence }),
    });
    function authorizationTarget(url) {
      const target = new URL(url);
      if (target.origin !== OWNER_PDS_ORIGIN || target.pathname !== "/oauth/authorize") return null;
      return target.href;
    }
    const authorizeRedirect = (target) => new Response(null, { status: 303, headers: {
      Location: target, "Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
    } });
    function grantPage(content, allowIssuer = false, status = 200, callbackOrigin) {
      const formDestinations = [allowIssuer ? OWNER_PDS_ORIGIN : null, callbackOrigin].filter(Boolean).join(" ");
      return new Response(`<!doctype html><meta charset="utf-8"><title>Manage preview grants</title>
        <h1>Manage preview grants</h1>${content}`, { status, headers: {
        "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store",
        "Content-Security-Policy": `default-src 'none'; form-action 'self'${formDestinations ? " " + formDestinations : ""}; frame-ancestors 'none'; base-uri 'none'`,
        "Referrer-Policy": "origin",
      } });
    }
    async function ownedGrant(ownerSession, userId, grant, setup) {
      if (grant.userId !== userId) return null;
      const evidence = revocationEvidence(`grant:${userId}:${grant.id}`, grant, mcp, BINDINGS);
      if (!evidence || (evidence.purpose === "setup") !== setup) return null;
      const facts = setup ? { clientId: evidence.clientId, grantId: evidence.grantId, correlation: evidence.correlation } : evidence;
      const result = await recordGrant(setup ? "setup-inspect" : "inspect-grant", ownerSession, facts);
      if (result.status === 404) return setup ? { evidence: facts, binding: { cleanupPending: true } } : null;
      if (!result.ok) throw new Error("Preview grant lookup unavailable");
      const binding = await result.json();
      if (setup && binding.approved !== true) return null;
      return { evidence: facts, binding };
    }
    async function manageGrants(ownerSession, selected, setup = false) {
      if (setup && !setupEnabled) return new Response(null, { status: 404 });
      const identity = await recordGrant(setup ? "setup-owner" : "owner", ownerSession);
      if (!identity.ok) return new Response(null, { status: 401 });
      const { did } = await identity.json();
      const userId = base64url(encoder.encode(did));
      // The private owner lookup authenticates the DID. Grant inspection below
      // separately proves the exact client, participant, and Space.
      const items = [];
      let cursor;
      do {
        const page = await api.listUserGrants(userId, { cursor });
        items.push(...page.items);
        cursor = page.cursor;
      } while (cursor);
      if (selected) {
        const grant = items.find(({ id }) => id === selected.grantId);
        if (!grant || grant.clientId !== selected.clientId || grant.resource !== mcp ||
            grant.metadata?.correlation !== selected.correlation) return new Response(null, { status: 409 });
        const current = await ownedGrant(ownerSession, userId, grant, setup);
        if (!current || (!setup && (current.binding.agent !== selected.agent || current.binding.space !== selected.space))) {
          return new Response(null, { status: 409 });
        }
        if (setup) {
          const revoked = await recordGrant("setup-revoke", ownerSession, current.evidence);
          if (revoked.status !== 204) return new Response(null, { status: 409 });
        }
        try {
          await api.revokeGrant(selected.grantId, userId);
        } catch (error) {
          if (!setup) throw error;
          return grantPage('<p>Room proposal access is blocked. Issuer cleanup is pending.</p><a href="/grants">Retry cleanup</a>', false, 503);
        }
        return grantPage('<p>Grant revoked.</p><a href="/grants">Manage preview grants</a>');
      }
      const rows = (await Promise.all(items.map(async (grant) => {
        const owned = await ownedGrant(ownerSession, userId, grant, setup);
        if (!owned) return null;
        const client = await api.lookupClient(grant.clientId);
        return { ...owned.evidence, ...owned.binding, name: client?.clientName, createdAt: grant.createdAt };
      }))).filter(Boolean);
      if (!rows.length) return grantPage("<p>No active preview grants.</p>");
      const id = crypto.randomUUID();
      if (!await store.put("manage", id, { ownerSession, rows, setup })) return new Response(null, { status: 503 });
      return grantPage(`<form method="post" action="/grants"><input type="hidden" name="manage" value="${id}">
        <fieldset><legend>Select the exact grant to revoke</legend>${rows.map((row, index) => `<p><label>
        <input type="radio" name="grant" value="${index}" required>
        ${escapeHtml(row.name ?? "OAuth client")} · Client ID <code>${escapeHtml(row.clientId)}</code>
        ${setup ? (row.cleanupPending ? "· Room proposal · cleanup pending" : "· Room proposal only") : `· Agent <code>${escapeHtml(row.agent)}</code> · Space <code>${escapeHtml(row.space)}</code>`}
        · Grant ID <code>${escapeHtml(row.grantId)}</code> · ${escapeHtml(new Date(row.createdAt * 1000).toISOString())}
        </label></p>`).join("")}</fieldset><button>Revoke selected grant</button></form>`);
    }
    if (management) {
      if (!nativeSignIn) return new Response(null, { status: 404 });
      if (request.method === "GET") return grantPage(`<form method="post" action="/grants">
        <label>Owner handle <input name="handle" autocomplete="username" required></label>
        <button>Sign in</button>${setupEnabled ? '<button name="setup" value="1">Manage room proposal grants</button>' : ""}</form>`, true);
      if (request.method !== "POST") return new Response(null, { status: 405 });
      if (!request.headers.get("Content-Type")?.startsWith("application/x-www-form-urlencoded")) {
        return new Response(null, { status: 415 });
      }
      const form = await request.formData();
      if (form.has("manage")) {
        const pending = await store.take("manage", form.get("manage"));
        const choice = form.get("grant");
        const row = typeof choice === "string" && /^(0|[1-9][0-9]*)$/.test(choice) && pending?.rows[Number(choice)];
        return row ? manageGrants(pending.ownerSession, row, pending.setup) : new Response(null, { status: 400 });
      }
      return startOwnerLogin(form.get("handle"), { management: true, setup: setupEnabled && form.get("setup") === "1" });
    }
    async function startOwnerLogin(handle, next) {
      if (typeof handle !== "string" || !handle || handle.length > 253) return new Response(null, { status: 400 });
      const started = await recordGrant(next.setup ? "setup-login-start" : "login-start", null, { handle });
      if (!started.ok) return new Response(null, { status: 403 });
      const { state, context, authorizationUrl } = await started.json();
      const target = authorizationTarget(authorizationUrl);
      if (!validConsentId(state) || !state.startsWith("login-") || typeof context !== "string" || !context || !target) {
        return new Response(null, { status: 503 });
      }
      if (!await store.put("login", state, { ...next, context })) return new Response(null, { status: 503 });
      return authorizeRedirect(target);
    }
    async function setupReview(authorizationUrl, ownerSession) {
      const auth = await api.parseAuthRequest(new Request(authorizationUrl));
      if (!setupEnabled || !targetsMcp(auth) || !hasSetupScope(auth.scope)) return new Response(null, { status: 400 });
      const identity = await recordGrant("setup-owner", ownerSession);
      if (!identity.ok) return new Response(null, { status: 401 });
      const { did } = await identity.json();
      if (typeof did !== "string" || !did.startsWith("did:")) return new Response(null, { status: 403 });
      const id = crypto.randomUUID();
      if (!await store.put("consent", id, { authorizationUrl, setup: true, verified: { did, ownerSession } })) {
        return new Response(null, { status: 503 });
      }
      const client = await api.lookupClient(auth.clientId);
      if (!client) return new Response(null, { status: 400 });
      const redirect = new URL(auth.redirectUri);
      const callbackOrigin = ["http:", "https:"].includes(redirect.protocol) ? redirect.origin : undefined;
      return grantPage(`<p>Allow ${escapeHtml(client.clientName ?? "OAuth client")}
        (<code>${escapeHtml(auth.clientId)}</code>) to propose a private room for
        <code>${escapeHtml(did)}</code> at <code>${escapeHtml(mcp)}</code>.
        You must approve the room separately.</p>
        <form method="post" action="/authorize"><input type="hidden" name="consent" value="${id}">
        <button>Approve room proposals</button></form>`, false, 200, callbackOrigin);
    }
    async function approveSetup(pending) {
      const { authorizationUrl, verified: { did, ownerSession } } = pending;
      const auth = await api.parseAuthRequest(new Request(authorizationUrl));
      if (!setupEnabled || !targetsMcp(auth) || !hasSetupScope(auth.scope)) return new Response(null, { status: 400 });
      const identity = await recordGrant("setup-owner", ownerSession);
      if (!identity.ok || (await identity.json()).did !== did) return new Response(null, { status: 401 });
      const userId = base64url(encoder.encode(did));
      const correlation = crypto.randomUUID();
      const metadata = { purpose: "setup", ownerDid: did, clientId: auth.clientId, correlation };
      const { redirectTo } = await api.completeAuthorization({
        request: auth, userId, metadata, props: metadata, scope: auth.scope, revokeExistingGrants: false,
      });
      const { items } = await api.listUserGrants(userId);
      const grant = items.find(item => item.resource === mcp && item.userId === userId &&
        item.clientId === auth.clientId && hasSetupScope(item.scope ?? []) &&
        item.metadata?.purpose === "setup" && item.metadata?.correlation === correlation);
      if (!grant) return new Response(null, { status: 503 });
      const evidence = { clientId: auth.clientId, grantId: grant.id, correlation };
      try {
        const approved = await recordGrant("setup-approve", ownerSession, evidence);
        if (approved.status !== 204) throw new Error("Setup approval refused");
      } catch {
        // Never release the code after an unconfirmed write. Attempt both
        // cleanups even if either endpoint is unavailable.
        await recordGrant("setup-revoke", ownerSession, evidence).catch(() => {});
        await api.revokeGrant(grant.id, userId).catch(() => {});
        return new Response(null, { status: 503 });
      }
      return Response.redirect(redirectTo, 303);
    }
    async function ownerReview(authorizationUrl, ownerSession) {
      const identity = await recordGrant("owner", ownerSession);
      if (!identity.ok) return new Response(null, { status: 401 });
      const { did, binding, participants } = await identity.json();
      if (!participants?.length && (!binding?.agent || !binding?.space)) return new Response(null, { status: 403 });
      const auth = await api.parseAuthRequest(new Request(authorizationUrl));
      let enrolled = false;
      if (nativeSignIn && !participants?.length) {
        const status = await recordGrant("enrollment-status", ownerSession);
        if (!status.ok) return new Response(null, { status: 403 });
        enrolled = (await status.json()).enrolled === true;
      }
      return consentPage(store, authorizationUrl, auth, { did, binding, participants, ownerSession, enrolled },
        enrollmentRelay && !enrolled ? new URL(OWNER_PDS_ORIGIN).origin : undefined);
    }
    if (callback) {
      if (request.method !== "POST") return new Response(null, { status: 405 });
      if (!request.headers.get("Content-Type")?.startsWith("application/x-www-form-urlencoded")) {
        return new Response(null, { status: 403 });
      }
      const form = await request.formData();
      const state = form.get("state");
      const code = form.get("code");
      if (typeof state !== "string" || typeof code !== "string" || !code || code.length > 512 ||
          form.get("issuer") !== OWNER_PDS_ORIGIN) return new Response(null, { status: 400 });
      if (nativeSignIn && state.startsWith("login-")) {
        const pending = await store.take("login", state);
        if (!pending) return new Response(null, { status: 400 });
        const finished = await recordGrant("login-finish", null, {
          state, code, issuer: OWNER_PDS_ORIGIN, context: pending.context,
        });
        if (!finished.ok) return new Response(null, { status: 403 });
        const { session } = await finished.json();
        if (typeof session !== "string" || !session) return new Response(null, { status: 403 });
        const ownerSession = `Preview ${session}`;
        if (pending.management) return manageGrants(ownerSession, undefined, pending.setup);
        if (pending.setup) return setupReview(pending.authorizationUrl, ownerSession);
        return ownerReview(pending.authorizationUrl, ownerSession);
      }
      const pending = await store.take("enrollment", state);
      if (!pending) return new Response(null, { status: 400 });
      const finished = await recordGrant(pending.verified.shared ? "participant-enrollment-finish" : "enrollment-finish", pending.verified.ownerSession, {
        state, code, issuer: OWNER_PDS_ORIGIN, ...(pending.verified.shared && { binding: pending.verified.binding }),
      });
      if (finished.status !== 204) return new Response(null, { status: 403 });
      const auth = await api.parseAuthRequest(new Request(pending.authorizationUrl));
      return consentPage(store, pending.authorizationUrl, auth, { ...pending.verified, enrolled: true });
    }
    if (url.pathname === "/authorize" || (fixture && url.pathname === "/fixture/revoke")) {
      let ownerSession = fixture ? request.headers.get("X-Fixture-Owner-Session") : null;
      let approvedBinding;
      let authorizationRequest = request;
      if (BRIDGE_TOKEN && url.pathname === "/authorize") {
        if (request.method === "GET") {
          let auth;
          try {
            auth = await api.parseAuthRequest(request);
          } catch (error) {
            if (error instanceof AuthorizationError) return new Response(null, { status: 400 });
            throw error;
          }
          if (!fixture && !targetsMcp(auth)) return new Response(null, { status: 400 });
          if (auth.scope.includes(setupScope) && (!setupEnabled || !hasSetupScope(auth.scope))) {
            return new Response(null, { status: 400 });
          }
          return consentPage(store, request.url, auth, undefined, nativeSignIn ? new URL(OWNER_PDS_ORIGIN).origin : undefined, nativeSignIn);
        }
        if (!browserApproval) return new Response(null, { status: 405 });
        if (!request.headers.get("Content-Type")?.startsWith("application/x-www-form-urlencoded")) {
          return new Response(null, { status: 415 });
        }
        const form = await request.formData();
        const id = form.get("consent");
        const pending = await store.take("consent", id);
        if (!pending) return new Response(null, { status: 400 });
        authorizationRequest = new Request(pending.authorizationUrl);
        const auth = await api.parseAuthRequest(authorizationRequest);
        if (pending.setup) return approveSetup(pending);
        if (auth.scope.includes(setupScope)) {
          if (!setupEnabled || !targetsMcp(auth) || !hasSetupScope(auth.scope)) return new Response(null, { status: 400 });
          return startOwnerLogin(form.get("handle"), { setup: true, authorizationUrl: pending.authorizationUrl });
        }
        if (pending.verified) {
          ownerSession = pending.verified.ownerSession;
          approvedBinding = pending.verified;
          if (approvedBinding.participants?.length && !approvedBinding.shared) {
            const choice = form.get("participant");
            if (typeof choice !== "string" || !/^(0|[1-9][0-9]{0,2})$/.test(choice)) return new Response(null, { status: 400 });
            const binding = approvedBinding.participants[Number(choice)];
            if (!binding || !enrollmentRelay) return new Response(null, { status: 403 });
            const status = await recordGrant("participant-enrollment-status", ownerSession, { binding });
            if (!status.ok) return new Response(null, { status: 403 });
            approvedBinding = { ...approvedBinding, binding, shared: true, enrolled: (await status.json()).enrolled === true };
            pending.verified = approvedBinding;
          }
          if (enrollmentRelay && !approvedBinding.enrolled) {
            const started = await recordGrant(approvedBinding.shared ? "participant-enrollment-start" : "enrollment-start",
              ownerSession, approvedBinding.shared ? { binding: approvedBinding.binding } : undefined);
            if (!started.ok) return new Response(null, { status: 403 });
            const { state, authorizationUrl } = await started.json();
            const target = authorizationTarget(authorizationUrl);
            if (!validConsentId(state) || !target) return new Response(null, { status: 503 });
            if (!await store.put("enrollment", state, pending)) return new Response(null, { status: 503 });
            return authorizeRedirect(target);
          }
        } else {
          if (nativeSignIn) {
            return startOwnerLogin(form.get("handle"), { authorizationUrl: pending.authorizationUrl });
          }
          const login = await OWNER_PDS.fetch(new URL("/xrpc/com.atproto.server.createSession", OWNER_PDS_ORIGIN), {
            method: "POST",
            redirect: "manual",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ identifier: form.get("handle"), password: form.get("password") }),
          });
          if (!login.ok) return new Response(null, { status: 401 });
          const { accessJwt } = await login.json();
          if (typeof accessJwt !== "string" || !accessJwt) return new Response(null, { status: 401 });
          ownerSession = `Bearer ${accessJwt}`;
          return ownerReview(pending.authorizationUrl, ownerSession);
        }
      }
      let owner;
      if (BRIDGE_TOKEN && ownerSession) {
        const identity = await recordGrant("owner", ownerSession);
        if (identity.ok) {
          const { did, binding, participants } = await identity.json();
          const allowed = approvedBinding?.shared ? participants : [binding];
          if (approvedBinding && (approvedBinding.did !== did || !allowed?.some((candidate) =>
              candidate?.space === approvedBinding.binding.space && candidate?.agent === approvedBinding.binding.agent))) {
            return new Response(null, { status: 403 });
          }
          // The issuer uses colon-delimited storage keys. Encode the DID
          // losslessly as its issuer subject and retain the DID for dispatch.
          const userId = base64url(encoder.encode(did));
          if (JSON.parse(BINDINGS)[userId]?.ownerDid === did) {
            owner = { userId };
          } else if (approvedBinding?.shared && approvedBinding.did === did) {
            owner = { userId, ownerDid: did };
          }
        }
      } else if (!BRIDGE_TOKEN) {
        owner = owners.get(request.headers.get("X-Fixture-Owner"));
      }
      if (!owner) return new Response(null, { status: 401 });

      if (url.pathname === "/fixture/revoke" && request.method === "GET") {
        const { items } = await api.listUserGrants(owner.userId);
        return Response.json(items.map(({ id }) => id));
      }
      if (url.pathname === "/fixture/revoke" && request.method === "POST") {
        const { grantId } = await request.json();
        const { items } = await api.listUserGrants(owner.userId);
        const grant = items.find(({ id }) => id === grantId);
        if (!grant) return new Response(null, { status: 404 });
        if (BRIDGE_TOKEN && grant.resource === mcp) {
          const evidence = { ...grant.metadata, clientId: grant.clientId, grantId };
          const revoked = await recordGrant("revoke", ownerSession, evidence);
          if (!revoked.ok) return new Response(null, { status: 503 });
          await api.revokeGrant(grantId, owner.userId);
          const acknowledged = await recordGrant("issuer-cleaned", ownerSession, evidence);
          return new Response(null, { status: acknowledged.ok ? 204 : 503 });
        }
        await api.revokeGrant(grantId, owner.userId);
        return new Response(null, { status: 204 });
      }
      if (url.pathname === "/authorize" && (browserApproval || request.method === "GET")) {
        const auth = await api.parseAuthRequest(authorizationRequest);
        const granted = auth.scope.filter((requested) => requested === scope || requested === "offline_access");
        const durable = BRIDGE_TOKEN && targetsMcp(auth);
        let evidence;
        if (durable) {
          const canonical = JSON.stringify({ ...auth, scope: [...new Set(auth.scope)].sort(), resource: mcp });
          const approval = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(canonical))));
          const begin = await recordGrant(approvedBinding?.shared ? "begin-participant" : "begin", ownerSession, { approval, clientId: auth.clientId, binding: approvedBinding?.binding });
          if (!begin.ok) return new Response(null, { status: begin.status });
          const { correlation } = await begin.json();
          evidence = { approval, clientId: auth.clientId, correlation, ownerDid: approvedBinding?.did };
        }
        const { redirectTo } = await api.completeAuthorization({
          request: auth,
          userId: owner.userId,
          metadata: evidence,
          props: owner,
          // The durable adapter must acknowledge revocation separately.
          ...(BRIDGE_TOKEN ? { revokeExistingGrants: false } : {}),
          scope: granted,
        });
        if (durable) {
          const { items } = await api.listUserGrants(owner.userId);
          const grant = items.find(({ metadata, resource, userId, clientId }) =>
            metadata?.correlation === evidence.correlation && resource === mcp &&
            userId === owner.userId && clientId === auth.clientId);
          if (!grant) return new Response(null, { status: 503 });
          const observed = { ...evidence, grantId: grant.id };
          if (fixture && request.headers.get("X-Fixture-Lose-Redirect") === "yes") {
            // The issuer grant exists, but the browser never receives its code.
            return new Response(null, { status: 503 });
          }
          const approved = await recordGrant("approve", ownerSession, observed);
          if (!approved.ok) {
            return new Response(null, { status: 403 });
          }
        }
        return Response.redirect(redirectTo, 303);
      }
      return new Response(null, { status: 405 });
    }
    if (url.pathname === resourcePath || url.pathname === "/.well-known/oauth-protected-resource" + resourcePath) {
      const endpoint = new OAuthResourceServer({
        resourceMetadata: { resource: mcp, authorization_servers: [origin] },
        requiredScopes: setupEnabled ? [] : [scope],
        validateToken: () => (audience, token) => issuer.validateToken(audience, token, env),
        handler: {
          async fetch(request, _env, authenticated) {
            const setup = setupEnabled && hasSetupScope(authenticated.auth.scope);
            const chat = authenticated.auth.scope.includes(scope) && !authenticated.auth.scope.includes(setupScope);
            if (!setup && !chat) return new Response(null, { status: 403 });
            const headers = new Headers();
            let body = request.body;
            let target = SPACES_URL;
            if (SIGNER) {
              if (request.method !== "POST") return new Response(null, { status: 405 });
              const signer = JSON.parse(SIGNER);
              // validateToken has already verified the resource, expiry and
              // scope. unwrapToken exposes the library's stable grant ID.
              const verified = await api.unwrapToken(authenticated.auth.token);
              if (!verified || verified.userId !== authenticated.auth.userId || !verified.grantId
                  || authenticated.auth.audience !== mcp) return new Response(null, { status: 401 });
              const ownerDid = JSON.parse(BINDINGS)[verified.userId]?.ownerDid ?? authenticated.props?.ownerDid;
              if (typeof ownerDid !== "string" || base64url(encoder.encode(ownerDid)) !== verified.userId) {
                return new Response(null, { status: 403 });
              }
              body = await request.arrayBuffer();
              if (body.byteLength > 64 * 1024) return new Response(null, { status: 413 });
              let purpose;
              if (setup) {
                const props = verified.grant.props;
                if (!hasSetupScope(verified.grant.scope) || props?.purpose !== "setup" ||
                    props.ownerDid !== ownerDid || props.clientId !== verified.grant.clientId ||
                    typeof props.correlation !== "string") return new Response(null, { status: 403 });
                const handshake = setupHandshake(body);
                if (handshake) return handshake;
                if (!isSetupCall(body)) return new Response(null, { status: 403 });
                signer.method = "vlpds.agent.setupDispatch";
                purpose = { clientId: verified.grant.clientId, correlation: props.correlation };
              }
              const assertion = await signDispatch(signer, origin, mcp, ownerDid, verified.grantId, body, purpose, verified.grant.clientId);
              headers.set("Authorization", `Bearer ${assertion}`);
              target = new URL("/xrpc/" + signer.method, SPACES_URL);
            } else {
              const binding = JSON.parse(BINDINGS)[authenticated.props.binding];
              if (!binding) return new Response(null, { status: 403 });
              headers.set("Authorization", `Bearer ${binding.token}`);
            }
            // Only allowlisted protocol headers cross the private hop.
            for (const name of ["Accept", "Content-Type", "MCP-Protocol-Version"]) {
              const value = request.headers.get(name);
              if (value !== null) headers.set(name, value);
            }
            return SPACES.fetch(target, {
              method: request.method,
              headers,
              body,
              redirect: "manual",
            });
          },
        },
      });
      return endpoint.fetch(request, env, ctx);
    }
    return issuer.fetch(request, env, ctx);
  },
};

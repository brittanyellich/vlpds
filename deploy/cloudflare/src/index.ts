import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";
import { permitted, forwarded, containerRequest, chatPrivateRequest } from "./routing.ts";
import { OperatorGateway, operatorPath, secure } from "./operator.ts";
import { agentEnabled, agentEnvironment, runtimeEntrypoint } from "./runtime.ts";

import { vaultEnvironment, type VaultBindings } from "./vault.ts";

interface Env extends VaultBindings {
  PDS: DurableObjectNamespace<Pds>;
  CHAT_PRIVATE_ENABLED?: string;
  CHAT_PROFILE?: string;
  CHAT_BRIDGE_TOKEN?: string;
  PUBLIC_HOST: string;
  AGENT_A2A_ENABLED?: string;
  AGENT_A2A_REQUIRE_OWNER_CONSENT?: string;
  AGENT_A2A_EXPIRES_AT?: string;
  AGENT_A2A_RUNTIME?: string;
  AGENT_A2A_SIGNED_CARD_JSON?: string;
  AGENT_A2A_CARD_KEY_MULTIBASE?: string;
  AGENT_A2A_CALLER_DID?: string;
  AGENT_A2A_BRIDGE_KEY?: string;
  AGENT_A2A_KODY_TOKEN?: string;
  AGENT_A2A_CAPACITY?: string;
  ADMIN_HOST?: string;
  OPERATOR_DID?: string;
  HANDLE_DOMAIN: string;
  S3_BUCKET: string;
  S3_PREFIX: string;
  ENABLED: string;
  CF_ACCOUNT_ID: string;
  S3_ACCESS_KEY: string;
  S3_SECRET_KEY: string;
  JWT_SECRET: string;
  ADMIN_TOKEN: string;
  INTERNAL_TOKEN: string;
  KEK: string;
  PLC_ROTATION_KEY_HEX: string;
  PLC_RECOVERY_DID_KEY: string;
  EMAIL_FROM_ADDRESS: string;
  EMAIL_API_URL: string;
  EMAIL_API_TOKEN: string;
  DEPLOY_TOKEN?: string;
}

// Never change this name for an existing bucket/prefix: all traffic owns one instance.
const INSTANCE = "crate-pds-single";
const INACTIVITY_MS = 60 * 60 * 1000;
const HEARTBEAT_MS = 5 * 60 * 1000;
const DEPLOY_PATHS = new Set(["/_deploy/status", "/_deploy/restart"]);

async function deployAuthorized(request: Request, token?: string): Promise<boolean> {
  const supplied = request.headers.get("authorization")?.match(/^Bearer ([a-f0-9]{64})$/)?.[1];
  if (!token || !/^[a-f0-9]{64}$/.test(token) || !supplied) return false;
  const digest = async (value: string) => new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)));
  const [a, b] = await Promise.all([digest(token), digest(supplied)]);
  let difference = 0;
  for (let i = 0; i < a.length; i++) difference |= a[i] ^ b[i];
  return difference === 0;
}

/** The deployment is misconfigured. Trying again won't help. */
class ConfigurationError extends Error {}

type Failure = "configuration" | "startup" | "container" | "object";

// Log only which step failed. Exceptions here can carry URLs, accounts or secrets.
function logFailure(failure: Failure): void {
  console.error(JSON.stringify({ event: "pds_request_failed", failure }));
}

/**
 * The request was handed over and then the connection failed, so it may have
 * been carried out. Never replay it, and never suggest that a retry is safe.
 */
function outcomeUnknown(failure: "container" | "object"): Response {
  logFailure(failure);
  return new Response("Connection to the PDS failed. The request may have completed.", { status: 502 });
}

export class Pds extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    if (ctx.container?.running) {
      void ctx.blockConcurrencyWhile(() => ctx.container!.setInactivityTimeout(INACTIVITY_MS));
    }
  }

  private async ensureRunning(): Promise<void> {
    if (this.env.ENABLED !== "true") throw new ConfigurationError("Deployment is not enabled");
    const c = this.ctx.container;
    if (!c) throw new ConfigurationError("No container is attached");
    if (!c.running) {
      // One clock snapshot binds secret-bearing environment and entrypoint.
      const now = Math.floor(Date.now()/1000);
      const env = this.environment(now);
      c.start({ image: c.images.pds, instance: "standard-3", enableInternet: true, env,
        entrypoint: runtimeEntrypoint(agentEnabled(this.env, now)) });
    }
    await c.setInactivityTimeout(INACTIVITY_MS);
    await this.ctx.storage.setAlarm(Date.now() + HEARTBEAT_MS);
  }

  /** Everything that can throw in here is a configuration check. */
  private environment(now: number): Record<string, string> {
    try {
      return this.buildEnvironment(now);
    } catch (error) {
      throw new ConfigurationError(error instanceof Error ? error.message : "Invalid deployment configuration");
    }
  }

  private buildEnvironment(now: number): Record<string, string> {
    const e = this.env;
    const values: Record<string, string> = {
      ...(e.OPERATOR_DID ? { VLPDS_OPERATOR_DID: e.OPERATOR_DID } : {}),
      VLPDS_PUBLIC_URL: `https://${e.PUBLIC_HOST}`,
      VLPDS_HANDLE_DOMAIN: e.HANDLE_DOMAIN,
      VLPDS_HANDLE_DNS_OVER_HTTPS: "true",
      VLPDS_SERVICE_DID: `did:web:${e.PUBLIC_HOST}`,
      VLPDS_S3_ENDPOINT: `https://${e.CF_ACCOUNT_ID}.r2.cloudflarestorage.com`,
      VLPDS_S3_REGION: "auto", VLPDS_S3_BUCKET: e.S3_BUCKET, VLPDS_PREFIX: e.S3_PREFIX,
      VLPDS_S3_ACCESS_KEY: e.S3_ACCESS_KEY, VLPDS_S3_SECRET_KEY: e.S3_SECRET_KEY,
      VLPDS_JWT_SECRET: e.JWT_SECRET, VLPDS_ADMIN_TOKEN: e.ADMIN_TOKEN,
      VLPDS_INTERNAL_TOKEN: e.INTERNAL_TOKEN, VLPDS_KEK: e.KEK,
      VLPDS_PLC_ROTATION_KEY_K256_PRIVATE_KEY_HEX: e.PLC_ROTATION_KEY_HEX,
      VLPDS_PLC_RECOVERY_DID_KEY: e.PLC_RECOVERY_DID_KEY,
      VLPDS_EMAIL_FROM_ADDRESS: e.EMAIL_FROM_ADDRESS,
      VLPDS_EMAIL_API_URL: e.EMAIL_API_URL, VLPDS_EMAIL_API_TOKEN: e.EMAIL_API_TOKEN,
      ...vaultEnvironment(e),
      VLPDS_SPACES: "true", VLPDS_INVITE_REQUIRED: "true",
      VLPDS_MAX_BLOB_OVERRIDE_MB: "300",
      VLPDS_NODE_ID: "single", VLPDS_SHARDS: "1", VLPDS_LEASE_TTL_MS: "60000",
      VLPDS_SLATEDB_MANIFEST_POLL: "60s", VLPDS_MEMORY_BUDGET_MB: "3072",
      VLPDS_CACHE_DIR: "/var/lib/vlpds/cache", VLPDS_DISK_CACHE_MB: "1024",
      VLPDS_METRICS_LISTEN: "0.0.0.0:9583", VLPDS_LOG_FORMAT: "json",
      ...agentEnvironment(e, now),
      ...(e.CHAT_PRIVATE_ENABLED === "true" ? {
        VLPDS_CHAT_PROFILE: e.CHAT_PROFILE ?? "",
        VLPDS_CHAT_BRIDGE_TOKEN: e.CHAT_BRIDGE_TOKEN ?? "",
      } : {}),
    };
    for (const [key, value] of Object.entries(values)) {
      if (!value) throw new Error(`Missing required configuration: ${key}`);
    }
    if (!/^[a-f0-9]{32}$/.test(e.CF_ACCOUNT_ID)) throw new Error("Invalid Cloudflare account ID");
    return values;
  }

  private operator(): OperatorGateway | undefined {
    if (!this.env.ADMIN_HOST || !this.env.OPERATOR_DID) return;
    return new OperatorGateway(this.ctx.storage, {ADMIN_HOST:this.env.ADMIN_HOST, OPERATOR_DID:this.env.OPERATOR_DID, ADMIN_TOKEN:this.env.ADMIN_TOKEN});
  }

  async alarm(): Promise<void> {
    await this.operator()?.cleanup();
    if (this.env.ENABLED !== "true") {
      if (this.ctx.container?.running) this.ctx.container.signal(15);
      return;
    }
    // Schedule before startup so a failed start does not lose the recovery heartbeat.
    await this.ctx.storage.setAlarm(Date.now() + HEARTBEAT_MS);
    await this.ensureRunning();
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (this.env.ADMIN_HOST && url.protocol === "https:" && !url.port &&
        url.hostname === this.env.ADMIN_HOST && DEPLOY_PATHS.has(url.pathname)) {
      if (!await deployAuthorized(request, this.env.DEPLOY_TOKEN)) return new Response("Not found", { status: 404 });
      const container = this.ctx.container;
      if (!container) return secure(this.startFailure(new ConfigurationError("No container is attached"), false));
      const desired = container.images.pds;
      if (url.pathname === "/_deploy/status" && request.method === "GET") {
        const current = await container.inspect();
        return secure(Response.json({ desired, running: container.running, current: current?.image ?? null }));
      }
      if (url.pathname === "/_deploy/restart" && request.method === "POST") {
        if (request.headers.get("x-deploy-image") !== desired || !desired) {
          return new Response("Image mismatch", { status: 409 });
        }
        // inspect().image is not proof of which UI the running process serves.
        // A repeat deploy must actually stop the container even if its image
        // reference matches: otherwise a stale process can pass the old gate.
        const restarted = container.running;
        if (restarted) {
          // SIGTERM may produce a nonzero exit code; that still confirms exit.
          // A monitor failure without an exit code is not proof of shutdown.
          const stopped = container.monitor().then(
            () => "exited",
            (error: unknown) => typeof (error as { exitCode?: unknown })?.exitCode === "number" ? "exited" : "monitor-failed",
          );
          container.signal(15);
          let timer: ReturnType<typeof setTimeout> | undefined;
          const outcome = await Promise.race([
            stopped,
            new Promise<string>((resolve) => { timer = setTimeout(() => resolve("timeout"), 60_000); }),
          ]);
          if (timer) clearTimeout(timer);
          if (outcome !== "exited" || container.running)
            return secure(new Response("Container exit was not confirmed; no new image started", { status: 503 }));
        }
        try {
          await this.ensureRunning();
        } catch (error) {
          // No Retry-After: a restart is never repeated without checking status first.
          return secure(this.startFailure(error, false));
        }
        return secure(Response.json({ restarted, desired, starting: true }, { status: 202 }));
      }
      return new Response("Method not allowed", { status: 405 });
    }
    if (this.env.ADMIN_HOST && url.hostname === this.env.ADMIN_HOST) {
      try {
        const gateway = this.operator();
        if (!gateway || this.env.ENABLED !== "true") return new Response("Unavailable", {status:503});
        return secure(await gateway.handle(request, r => this.proxy(r)));
      } catch {
        // Never log OAuth URLs, codes, tokens or SDK exception payloads.
        return secure(new Response("Sign-in unavailable. Start again from the operator homepage.", {status:502}));
      }
    }
    if (!permitted(url, this.env.PUBLIC_HOST, this.env.HANDLE_DOMAIN, agentEnabled(this.env))) return new Response("Not found", { status: 404 });
    if (this.env.ENABLED !== "true") return new Response("Deployment pending preflight", { status: 503 });
    return this.proxy(request);
  }

  async chatDispatch(request: Request): Promise<Response> {
    const accepted = chatPrivateRequest(request);
    if (this.env.CHAT_PRIVATE_ENABLED !== "true" || this.env.ENABLED !== "true" || !accepted) {
      return new Response(null, { status: 404 });
    }
    const unavailable = await this.unavailable();
    if (unavailable) return unavailable;
    // Unlike the public path, a failure from here on still throws. Whether the
    // caller would resend after a 502 is unknown, and that could repeat a write.
    return this.ctx.container!.getTcpPort(2584).fetch(accepted);
  }

  private async proxy(request: Request): Promise<Response> {
    const unavailable = await this.unavailable();
    if (unavailable) return unavailable;
    try {
      // Preserve streams and WebSocket upgrades; never buffer archives or blobs in the Worker.
      return await this.ctx.container!.getTcpPort(2583).fetch(containerRequest(request));
    } catch {
      return outcomeUnknown("container");
    }
  }

  /** The response to give if the PDS can't take requests yet. Nothing has been sent, so a retry is safe. */
  private async unavailable(): Promise<Response | undefined> {
    try {
      await this.ensureRunning();
    } catch (error) {
      return this.startFailure(error, true);
    }
    if (!(await this.isReady())) return this.startingResponse();
  }

  private startFailure(error: unknown, retry: boolean): Response {
    if (error instanceof ConfigurationError) {
      logFailure("configuration");
      return new Response("PDS configuration error", { status: 500 });
    }
    logFailure("startup");
    return retry ? this.startingResponse() : new Response("PDS start was not confirmed", { status: 503 });
  }

  private async isReady(): Promise<boolean> {
    // Probe separately: retrying a user's POST after a connection failure could duplicate a write.
    try {
      const health = await this.ctx.container!.getTcpPort(2583)
        .fetch("http://container/xrpc/_health", { signal: AbortSignal.timeout(5000) });
      await health.body?.cancel();
      return health.ok;
    } catch {
      return false;
    }
  }

  private startingResponse(): Response {
    return new Response("PDS starting", { status: 503, headers: { "Retry-After": "5" } });
  }
}

/** Bound only to the Chat MCP Worker. Public routing never calls this method. */
export class ChatDispatch extends WorkerEntrypoint<Env> {
  async fetch(request: Request): Promise<Response> {
    if (this.env.CHAT_PRIVATE_ENABLED !== "true") return new Response(null, { status: 404 });
    // A failure here throws on purpose: see chatDispatch.
    return this.env.PDS.getByName(INSTANCE).chatDispatch(request);
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const admin = !!env.ADMIN_HOST && operatorPath(url, env.ADMIN_HOST);
    const deploy = !!env.ADMIN_HOST && url.protocol === "https:" && !url.port &&
      url.hostname === env.ADMIN_HOST && DEPLOY_PATHS.has(url.pathname);
    if (!admin && !deploy && !permitted(url, env.PUBLIC_HOST, env.HANDLE_DOMAIN, agentEnabled(env))) return new Response("Not found", { status: 404 });
    try {
      return await env.PDS.getByName(INSTANCE).fetch(forwarded(request));
    } catch {
      const response = outcomeUnknown("object");
      return admin || deploy ? secure(response) : response;
    }
  },
} satisfies ExportedHandler<Env>;

import assert from "node:assert/strict";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { createHash, generateKeyPairSync, randomBytes } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:net";
import { request as httpRequest } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { getCACertificates, setDefaultCACertificates } from "node:tls";
import { setTimeout as delay } from "node:timers/promises";
import { createInterface } from "node:readline";
import { authorizeSetup, startBrowser } from "./standalone-browser.mjs";
import { packagePreview } from "./preview-package.mjs";

const [pdsBinary, workerd, provider, moto, chrome] = process.argv.slice(2);
assert.ok(pdsBinary && workerd && provider && moto, "Usage: node check-standalone-preview.mjs /path/to/vlpds /path/to/workerd /path/to/provider.mjs /path/to/moto_server");
const input = chrome && createInterface({ input: process.stdin });
const commands = input && input[Symbol.asyncIterator]();
const local = commands && JSON.parse((await commands.next()).value);
if (local) assert.match(local.plc, /^http:\/\/127\.0\.0\.1:[1-9][0-9]*$/);
const directory = await mkdtemp(join(tmpdir(), "exp711-standalone-"));
const processes = [];
const env = { PATH: process.env.PATH, TMPDIR: directory };
const sockets = Array.from({ length: 7 }, () => createServer());
const randomSecret = () => randomBytes(32).toString("hex");

async function stop(child) {
  if (child.exitCode !== null || child.signalCode !== null) return;
  const exited = new Promise((resolve) => child.once("exit", resolve));
  child.kill();
  const timer = setTimeout(() => child.kill("SIGKILL"), 6000);
  try {
    await exited;
  } finally {
    clearTimeout(timer);
  }
}

async function ready(child, url) {
  for (let attempt = 0; attempt < 100; attempt++) {
    assert.equal(child.exitCode, null, "preview process exited during startup");
    const response = await fetch(url, { signal: AbortSignal.timeout(1000) }).catch(() => undefined);
    if (response?.ok) return response;
    await delay(50);
  }
  assert.fail("preview listener did not become ready");
}

let clientCallback;
let pdsProxy;
try {
  for (const socket of sockets) {
    await new Promise((resolve, reject) => socket.once("error", reject).listen(0, "127.0.0.1", resolve));
  }
  const [pds, recovery, worker, storage, clientListener, pdsTls, metrics] = sockets.map((socket) => `127.0.0.1:${socket.address().port}`);
  for (const socket of sockets) await new Promise((resolve) => socket.close(resolve));
  const issuer = `https://${worker}`;
  const versioned = Boolean(local) && process.env.EXP713_V1_SMOKE === "1";
  const resourcePath = versioned ? "/mcp/v1" : "/mcp";
  const serviceToken = randomSecret();
  const storageOrigin = `http://${storage}`;
  const bucket = "exp711-standalone";
  const accessKeyFile = join(directory, "s3-access");
  const secretKeyFile = join(directory, "s3-secret");
  const accessKey = randomSecret();
  const secretKey = randomSecret();
  await writeFile(accessKeyFile, accessKey, { mode: 0o600 });
  await writeFile(secretKeyFile, secretKey, { mode: 0o600 });
  const s3 = spawn(moto, ["-H", "127.0.0.1", "-p", storage.split(":")[1]], {
    env, stdio: ["ignore", "ignore", "ignore"],
  });
  processes.push(s3);
  await ready(s3, storageOrigin);
  execFileSync("aws", ["--endpoint-url", storageOrigin, "s3api", "create-bucket", "--bucket", bucket], {
    env: { ...env, AWS_ACCESS_KEY_ID: accessKey, AWS_SECRET_ACCESS_KEY: secretKey, AWS_DEFAULT_REGION: "us-east-1" },
    stdio: "ignore",
  });
  const wrappingKeyFile = join(directory, "wrapping-key");
  const serviceTokenFile = join(directory, "service-token");
  const profile = join(directory, "pds.json");
  await writeFile(wrappingKeyFile, randomSecret(), { mode: 0o600 });
  await writeFile(serviceTokenFile, serviceToken, { mode: 0o600 });
  const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const signer = local?.signer ?? { iss: "did:web:signer.invalid", aud: "did:web:pds.invalid",
    method: "vlpds.agent.dispatch", jwk: privateKey.export({ format: "jwk" }) };
  await writeFile(join(directory, "tls.cnf"), "[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=127.0.0.1\n[ext]\nsubjectAltName=IP:127.0.0.1,DNS:preview-pds.example.com\n", { mode: 0o600 });
  execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
    "-config", "tls.cnf", "-keyout", "issuer-key.pem", "-out", "issuer-cert.pem"], { cwd: directory, env, stdio: "ignore" });
  const pem = await readFile(join(directory, "issuer-cert.pem"), "utf8");
  setDefaultCACertificates([...getCACertificates("default"), pem]);
  const pdsOrigin = local ? `https://preview-pds.example.com:${pdsTls.split(":")[1]}` : `http://${pds}`;
  const draftSmoke = Boolean(local) && process.env.EXP713_DRAFT_SMOKE === "1";
  const draftUi = draftSmoke && process.env.EXP713_DRAFT_UI === "1";
  const privatePds = `http://${pds}`;
  const fetchPds = (url, options) => fetch(url.replace(pdsOrigin, local ? `https://${pdsTls}` : pdsOrigin), options);
  if (local) {
    const key = await readFile(join(directory, "issuer-key.pem"));
    const oauthRoutes = new Set([
      "/.well-known/oauth-authorization-server", "/oauth/jwks", "/oauth/par", "/oauth/token", "/oauth/revoke",
      "/oauth/authorize", "/oauth/authorize/sign-in", "/oauth/authorize/select", "/oauth/authorize/consent",
      "/exp711/client-metadata.json",
      "/exp711/sign-in-client.json", "/exp711/spaces-callback",
      "/xrpc/com.atproto.repo.describeRepo", "/xrpc/com.atproto.space.getDelegationToken",
      "/xrpc/com.atproto.space.authorizeSpaceSync", "/xrpc/com.atproto.space.getRecord",
      "/xrpc/com.atproto.space.listRecords", "/xrpc/com.atproto.space.listRepoOps", "/xrpc/com.atproto.space.createRecord",
    ]);
    pdsProxy = createHttpsServer({ cert: pem, key }, (request, response) => {
      const { pathname } = new URL(request.url, pdsOrigin);
      if (draftSmoke && !draftUi && request.method === "GET" &&
          ["/account/oauth/callback", "/account/group-chat/chat-consent/httpsdraft"].includes(pathname)) {
        response.writeHead(200, { "Content-Type": "text/html", "Cache-Control": "no-store" })
          .end("<title>Disposable draft callback</title>");
        return;
      }
      const draftUiRoute = draftUi && (
        pathname.startsWith("/assets/") || pathname.startsWith("/account/group-chat/") ||
        [
          "/.well-known/oauth-protected-resource", "/account/group-chat", "/account/oauth/callback", "/xrpc/vlpds.groupChat.listRooms",
          "/xrpc/vlpds.groupChat.registerRoomManagement", "/xrpc/vlpds.groupChat.createRoomSpace",
          "/xrpc/vlpds.groupChat.approveRoomMembers", "/xrpc/vlpds.groupChat.beginOwnerChat",
          "/xrpc/vlpds.groupChat.finishOwnerChat", "/xrpc/vlpds.groupChat.activateRoom",
          "/xrpc/vlpds.groupChat.prepareRoom", "/xrpc/vlpds.groupChat.getHistory", "/xrpc/vlpds.groupChat.send",
        ].includes(pathname)
      );
      const draftSignIn = draftUi && request.method === "POST" && pathname === "/xrpc/com.atproto.server.createSession";
      const draftMetadata = draftSmoke && request.method === "GET" &&
        /^\/exp713\/room-client\/[A-Za-z0-9_-]{43}$/.test(pathname);
      if (!oauthRoutes.has(pathname) && !draftUiRoute && !draftSignIn && !draftMetadata) {
        response.writeHead(404).end();
        return;
      }
      const upstream = httpRequest(privatePds + request.url, {
        method: request.method, agent: false, headers: { ...request.headers, "x-forwarded-proto": "https" },
      }, (result) => {
        response.writeHead(result.statusCode, result.headers);
        result.pipe(response);
      });
      upstream.on("error", () => response.writeHead(502).end());
      request.pipe(upstream);
    });
    await new Promise((resolve, reject) =>
      pdsProxy.once("error", reject).listen(Number(pdsTls.split(":")[1]), "127.0.0.1", resolve));
  }
  const profileConfig = {
    ...(draftSmoke && { draftRooms: true }),
    recoveryListen: recovery, wrappingKeyFile, issuer, serviceTokenFile, bindings: {},
    ...(versioned && { mcpResourcePath: resourcePath }),
    dispatchSigner: signer.iss, enrollmentRedirect: `${pdsOrigin}/exp711/spaces-callback`,
    ...(local && { httpsEnrollment: { pdsIssuer: pdsOrigin, fixtureTls: {
      caFile: join(directory, "issuer-cert.pem"), listener: pdsTls, plcOrigin: local.plc,
    } } }),
    storage: { endpoint: storageOrigin, bucket, accessKeyFile, secretKeyFile },
  };
  await writeFile(profile, JSON.stringify(profileConfig), { mode: 0o600 });
  const args = [...(local ? [] : ["--dev-mode"]), "--spaces", "--crawlers", "127.0.0.1:1", "--metrics-listen", metrics, "--listen", pds, "--public-url", pdsOrigin,
    "--exp711-preview-profile", profile, "--service-did", signer.aud, "--plc-mode", local ? "directory" : "unregistered", "--shards", "4", "--memory-budget-mb", "8192", "--handle-domain", "vlpds.test"];
  if (draftUi) args.push("--ui-dir", resolve("ui/dist"));
  if (local) {
    const rotation = join(directory, "rotation-key");
    await writeFile(rotation, local.rotation, { mode: 0o600 });
    args.push("--plc-url", local.plc, "--plc-rotation-key-file", rotation);
    for (const flag of ["jwt-secret", "admin-token", "internal-token"]) {
      const path = join(directory, flag);
      await writeFile(path, randomSecret(), { mode: 0o600 });
      args.push(`--${flag}-file`, path);
    }
    const missingSecret = args.indexOf("--jwt-secret-file");
    const rejected = spawnSync(pdsBinary, args.filter((_, index) => index !== missingSecret && index !== missingSecret + 1),
      { env, encoding: "utf8", timeout: 5000 });
    assert.notEqual(rejected.status, 0);
    assert.match(rejected.stderr, /requires an absolute preview-only --jwt-secret-file/);
    const mismatchedPlc = [...args];
    mismatchedPlc[mismatchedPlc.indexOf("--plc-url") + 1] = `http://${recovery}`;
    const rejectedPlc = spawnSync(pdsBinary, mismatchedPlc, { env, encoding: "utf8", timeout: 5000 });
    assert.notEqual(rejectedPlc.status, 0);
    assert.match(rejectedPlc.stderr, /requires HTTPS PLC outside a pinned local TLS fixture/);
    for (const authority of ["ident.link", "example.com", "mcpchat.example.com"]) {
      args.push("--lexicon-authority-override", `${authority}=${signer.iss}`);
    }
  }
  async function startPds() {
    const child = spawn(pdsBinary, args, { env, stdio: ["ignore", "ignore", "inherit"] });
    processes.push(child);
    await ready(child, privatePds + "/xrpc/_health");
    return child;
  }

  const first = await startPds();
  const password = randomSecret();
  const signIn = (method) => fetch(privatePds + "/xrpc/com.atproto.server." + method, {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ handle: "preview.vlpds.test", identifier: "preview.vlpds.test", email: "preview@example.invalid", password }),
  });
  const account = await signIn("createAccount");
  assert.equal(account.status, 200, await account.clone().text());
  const { did, accessJwt } = await account.json();
  const grantPath = "/internal/agent-grant-recovery";
  const probe = (origin, token) => fetchPds(origin + grantPath, {
    method: "POST", headers: { "Content-Type": "application/json", Authorization: `Bearer ${serviceToken}`,
      ...(token ? { "X-Vlpds-Owner-Session": `Bearer ${token}` } : {}) },
    body: JSON.stringify({ operation: "owner" }),
  });
  assert.equal((await probe(pdsOrigin)).status, 404);
  assert.equal((await probe(`http://${recovery}`)).status, 403);

  const shared = Boolean(local) && process.env.EXP711_SHARED_SMOKE === "1";
  const agents = [];
  let draftOperation = "httpsdraft";
  let browser;
  let removeHistoricalMember;
  let binding = { agent: "did:web:preview-agent.invalid", space: `at:space/${did}/com.example.mcpchat/preview` };
  if (local) {
    browser = await startBrowser({ chrome, directory, pem, env, processes });
    for (const index of shared ? [0, 1] : [0]) {
      const handle = index === 0 ? "agent.vlpds.test" : "agent2.vlpds.test";
      const agentPassword = randomSecret();
      const method = index === 0 ? "vlpds.agent.provision" : "com.atproto.server.createAccount";
      const provision = await fetch(privatePds + "/xrpc/" + method, {
        method: "POST", headers: { ...(index === 0 && { Authorization: `Bearer ${accessJwt}` }), "Content-Type": "application/json" },
        body: JSON.stringify({ ...(index === 0 && { operationId: "standalone" }), handle,
          email: `agent${index}@example.invalid`, password: agentPassword }),
      });
      assert.equal(provision.status, 200, await provision.clone().text());
      const agent = await provision.json();
      if (index === 0) assert.equal(agent.status, "ready");
      agents.push({ did: agent.did, handle, password: agentPassword });
      console.log("EXP711_DECLARE " + JSON.stringify({ owner: did, agent: agent.did }));
      assert.equal((await commands.next()).value, "ok");
    }
    input.close();
    process.stdin.pause();
    const scope = "atproto repo:link.ident.endorsement?action=create " +
      `space:com.example.mcpchat?authority=${did}&skey=preview&manage=create&manage=update&collection=com.example.mcpchat.thread`;
    const setup = await authorizeSetup(browser, pdsOrigin, privatePds + "/exp711/spaces-callback",
      "preview.vlpds.test", password, scope,
      (url, options) => url.includes("/xrpc/") ? fetch(url.replace(pdsOrigin, privatePds), options) : fetchPds(url, options));
    for (const agent of agents) {
      const endorsement = await setup("com.atproto.repo.createRecord", {
        repo: did, collection: "link.ident.endorsement", rkey: agent.did,
        record: { $type: "link.ident.endorsement", agent: agent.did }, validate: false,
      });
      assert.equal(endorsement.status, 200, await endorsement.clone().text());
    }
    if (draftSmoke) {
      const request = (method, body) => fetch(privatePds + "/xrpc/vlpds.groupChat." + method, {
        method: "POST", headers: { Authorization: `Bearer ${accessJwt}`, "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      let spaceKey;
      async function clickSetup(label) {
        await browser.wait(`(() => {
          const button = Array.from(document.querySelectorAll("button")).find((button) =>
            !button.disabled && button.textContent.trim() === ${JSON.stringify(label)});
          if (!button) return false;
          setTimeout(() => button.click(), 0);
          return true;
        })()`, label);
      }
      if (draftUi) {
        await browser.navigate(pdsOrigin + "/account/group-chat");
        await browser.wait('Boolean(document.querySelector(".signin input[type=password]"))', "app owner sign-in");
        await browser.evaluate(`(() => {
          const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
          for (const [selector, value] of [
            [".signin input[type=text]", "preview.vlpds.test"],
            [".signin input[type=password]", ${JSON.stringify(password)}],
          ]) {
            const field = document.querySelector(selector);
            setter.call(field, value);
            field.dispatchEvent(new Event("input", { bubbles: true }));
          }
          return true;
        })()`);
        await clickSetup("Sign in");
        await browser.wait('Boolean(document.querySelector("#room-title"))', "signed-in room list");
        await browser.evaluate(`(() => {
          const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
          for (const [index, value] of ["Disposable HTTPS draft", ...${JSON.stringify(agents.map(({ did }) => did))}].entries()) {
            const field = document.querySelector(index ? "#room-agent-" + (index - 1) : "#room-title");
            setter.call(field, value);
            field.dispatchEvent(new Event("input", { bubbles: true }));
          }
          return true;
        })()`);
        await clickSetup("Save room setup");
        const href = await browser.wait(`location.pathname.startsWith("/account/group-chat/setup/") &&
          document.body.textContent.includes("Review room setup") && location.href`, "saved room draft review");
        draftOperation = new URL(href).pathname.split("/").at(-1);
        assert.match(draftOperation, /^[a-z0-9]+$/);
        const listing = await fetch(privatePds + "/xrpc/vlpds.groupChat.listRooms", {
          headers: { Authorization: `Bearer ${accessJwt}` },
        });
        assert.equal(listing.status, 200);
        spaceKey = (await listing.json()).setupDrafts[draftOperation].spaceKey;
        const setupUrl = pdsOrigin + "/account/group-chat/setup/" + draftOperation;
        await browser.navigate(setupUrl);
        await browser.wait('document.body.textContent.includes("Review room setup")', "signed-in draft review");
        console.log("Passed real HTTPS app room draft creation");
        console.log("Passed real HTTPS app sign-in before room setup");
        for (const [authorize, apply] of [
          ["Authorize Space creation", "Create private Space"],
          ["Authorize member access", "Add agents"],
        ]) {
          await clickSetup(authorize);
          await browser.pdsConsent(pdsOrigin, "preview.vlpds.test", password);
          await browser.wait(`location.href === ${JSON.stringify(setupUrl)}`, "app room management callback");
          await clickSetup(apply);
        }
        await browser.wait('document.body.textContent.includes("The invited agents are Space members.")',
          "app room membership");
        console.log("Passed the real HTTPS account UI creation and membership callbacks");
      } else {
        const prepared = await request("prepareRoom", { operationId: draftOperation, title: "Disposable HTTPS draft", agents: agents.map(({ did }) => did) });
        assert.equal(prepared.status, 200, await prepared.clone().text());
        ({ spaceKey } = await prepared.json());
        for (const [phase, method] of [["create", "createRoomSpace"], ["update", "approveRoomMembers"]]) {
          const registered = await request("registerRoomManagement", { operationId: draftOperation });
          assert.equal(registered.status, 200, await registered.clone().text());
          const { clientId, scope } = await registered.json();
          assert.ok(scope.includes(`skey=${spaceKey}&`));
          assert.ok(scope.endsWith(`manage=${phase}`));
          const apply = await authorizeSetup(browser, pdsOrigin, pdsOrigin + "/account/oauth/callback",
            "preview.vlpds.test", password, scope,
            (url, options) => url.includes("/xrpc/") ? fetch(url.replace(pdsOrigin, privatePds), options) : fetchPds(url, options),
            undefined, clientId);
          const applied = await apply("vlpds.groupChat." + method, { operationId: draftOperation });
          assert.equal(applied.status, 200, await applied.clone().text());
        }
      }
      const unknownClient = await fetchPds(pdsOrigin + "/exp713/room-client/" + "z".repeat(43));
      assert.equal(unknownClient.status, 404);
      const roster = await probe(`http://${recovery}`, accessJwt);
      assert.equal(roster.status, 200);
      assert.deepEqual((await roster.json()).participants.map(({ agent }) => agent).sort(), agents.map(({ did }) => did).sort());
      if (draftUi) {
        await clickSetup("Authorize owner chat");
      } else {
        const beginChat = await request("beginOwnerChat", { operationId: draftOperation });
        assert.equal(beginChat.status, 200, await beginChat.clone().text());
        const { authorizationUrl } = await beginChat.json();
        await browser.navigate(authorizationUrl);
      }
      const clientId = await browser.wait(`location.pathname === "/oauth/authorize" &&
        new URLSearchParams(location.search).get("client_id")`, "room chat client registration");
      const metadata = await fetchPds(clientId);
      assert.equal(metadata.status, 200);
      assert.equal(metadata.headers.get("cache-control"), "no-store");
      const registration = await metadata.json();
      assert.equal(registration.client_id, clientId);
      assert.deepEqual(registration.redirect_uris, [profileConfig.enrollmentRedirect]);
      assert.equal(registration.scope, "atproto");
      assert.ok(!JSON.stringify(registration).includes(spaceKey));
      await browser.pdsConsent(pdsOrigin, "preview.vlpds.test", password);
      if (draftUi) {
        const setupUrl = pdsOrigin + "/account/group-chat/setup/" + draftOperation;
        await browser.wait(`location.href === ${JSON.stringify(setupUrl)} &&
          document.body.textContent.includes("Owner chat access is approved.")`, "app owner consent callback");
        const setupEndpoint = await browser.evaluate('document.querySelector("#room-mcp-endpoint")?.value');
        assert.equal(setupEndpoint, issuer + resourcePath);
        await browser.evaluate(`Object.defineProperty(navigator, "clipboard", {
          value: { writeText: async (text) => { window.copiedEndpoint = text } },
        }) && true`);
        await clickSetup("Copy agent setup");
        await browser.wait('document.body.textContent.includes("Endpoint and Space copied.")', "clipboard confirmation");
        const setupSpace = await browser.evaluate('document.querySelector("#room-consent-space")?.value');
        assert.equal(setupSpace, `at:space/${did}/com.example.mcpchat/${spaceKey}`);
        assert.equal(await browser.wait('window.copiedEndpoint', "copied agent setup"),
          `MCP endpoint: ${setupEndpoint}\nSpace to select during consent: ${setupSpace}`);
        console.log("Passed the real HTTPS account UI owner chat callback");
      } else {
        const destination = pdsOrigin + "/account/group-chat/chat-consent/" + draftOperation + "#";
        const returned = new URL(await browser.wait(
          `location.href.startsWith(${JSON.stringify(destination)}) && location.href`, "owner chat callback",
        ));
        const params = new URLSearchParams(returned.hash.slice(1));
        const completion = { operationId: draftOperation, code: params.get("code"), state: params.get("state"), issuer: params.get("iss") };
        assert.equal(completion.issuer, pdsOrigin);
        const finished = await request("finishOwnerChat", completion);
        assert.equal(finished.status, 200, await finished.clone().text());
        assert.deepEqual(await finished.json(), { ownerChatReady: true });
        assert.equal((await request("finishOwnerChat", completion)).ok, false);
      }
      console.log("Passed separate owner chat consent and callback for an HTTPS draft");
      console.log("Passed registered HTTPS OAuth creation and membership consent for a browser room draft");
      binding = { agent: agents[0].did, space: `at:space/${did}/com.example.mcpchat/${spaceKey}` };
    } else {
      const created = await setup("com.atproto.space.createSpace", {
        spaceType: "com.example.mcpchat", skey: "preview", policy: { $type: "com.atproto.memberspace.policy" },
      });
      assert.equal(created.status, 200, await created.clone().text());
      const { space } = await created.json();
      assert.equal(space, binding.space);
      const member = await setup("com.atproto.memberspace.putMembers", {
        space, members: agents.map(({ did }) => ({ did, read: true, write: true })),
      });
      assert.equal(member.status, 200, await member.clone().text());
      binding = { agent: agents[0].did, space };
      if (shared) {
        profileConfig.sharedParticipants = { [did]: agents.map((agent) => ({ agent: agent.did, space })) };
        removeHistoricalMember = () => setup("com.atproto.memberspace.removeMembers", {
          space, dids: [agents[0].did],
        });
      }
    }
  }
  const config = await packagePreview({
    directory, provider, listener: worker, backend: recovery, ownerPds: pds, ownerPdsOrigin: pdsOrigin,
    bindings: local && !draftSmoke ? JSON.stringify({ [Buffer.from(did).toString("base64url")]: { ownerDid: did } }) : "{}",
    ...(versioned && { resourcePath }),
    bridgeToken: serviceToken, fixtureTests: false, enrollmentRelay: true, atprotoSignIn: Boolean(local), signer,
  });
  function startWorker() {
    const child = spawn(workerd, ["serve", config], { env, stdio: ["ignore", "ignore", "inherit"] });
    processes.push(child);
    return child;
  }
  let workerProcess = startWorker();
  const metadataPath = issuer + "/.well-known/oauth-authorization-server";
  const metadata = await ready(workerProcess, metadataPath);
  const oauth = await metadata.json();
  assert.equal(oauth.issuer, issuer);
  const resource = await fetch(issuer + "/.well-known/oauth-protected-resource" + resourcePath);
  const protectedResource = await resource.json();
  assert.equal(protectedResource.resource, issuer + resourcePath);
  assert.deepEqual(protectedResource.authorization_servers, [issuer]);
  const challenge = await fetch(issuer + resourcePath, { method: "POST" });
  assert.equal(challenge.status, 401);
  assert.ok(challenge.headers.get("WWW-Authenticate").includes(
    issuer + "/.well-known/oauth-protected-resource" + resourcePath));
  if (versioned) {
    assert.equal((await fetch(issuer + "/mcp", { method: "POST" })).status, 404);
    assert.equal((await fetch(issuer + "/.well-known/oauth-protected-resource/mcp")).status, 404);
  }
  assert.equal((await fetch(issuer + "/fixture/revoke")).status, 404);
  await stop(first);
  if (!draftSmoke) profileConfig.bindings[did] = binding;
  await writeFile(profile, JSON.stringify(profileConfig), { mode: 0o600 });
  const activePds = await startPds();
  const resumed = await signIn("createSession");
  assert.equal(resumed.status, 200);
  const credentials = await resumed.json();
  assert.equal(credentials.did, did);
  const owner = await probe(`http://${recovery}`, credentials.accessJwt);
  assert.equal(owner.status, 200);
  const consentRoster = await owner.json();
  assert.equal(consentRoster.did, did);
  assert.deepEqual(consentRoster.binding, draftSmoke ? null : binding);
  const expectedParticipants = draftSmoke
    ? agents.map(({ did: agent }) => ({ agent, space: binding.space }))
    : profileConfig.sharedParticipants?.[did] ?? [];
  const sorted = (participants) => participants.toSorted((a, b) => a.agent.localeCompare(b.agent));
  assert.deepEqual(sorted(consentRoster.participants), sorted(expectedParticipants));
  assert.equal((await probe(`http://${recovery}`)).status, 403);
  const callback = await fetchPds(profileConfig.enrollmentRedirect + "?" + new URLSearchParams({
    iss: pdsOrigin, code: "cod-fixture.value", state: "mcp-unknown",
  }));
  assert.equal(callback.status, 200);
  const wrongIssuer = await fetchPds(profileConfig.enrollmentRedirect + "?" + new URLSearchParams({
    iss: issuer, code: "cod-fixture.value", state: "mcp-unknown",
  }));
  assert.equal(wrongIssuer.status, 400);
  if (local) {
    const metadata = await fetchPds(pdsOrigin + "/exp711/client-metadata.json");
    assert.equal(metadata.status, 200);
    const registration = await metadata.json();
    assert.deepEqual(registration.redirect_uris, [profileConfig.enrollmentRedirect]);
    assert.equal(registration.scope, "atproto");
    assert.ok(!JSON.stringify(registration).includes(did), "client metadata must not reveal the owner or Space");
    const wrongCallback = pdsOrigin + "/exp711/wrong-callback";
    assert.equal((await fetchPds(wrongCallback)).status, 404);
    await authorizeSetup(browser, pdsOrigin, wrongCallback, "preview.vlpds.test", password, "atproto",
      fetchPds, registration.client_id);
  }
  assert.equal(callback.headers.get("cache-control"), "no-store");
  assert.ok((await callback.text()).includes(`action="${issuer}/spaces-callback"`));
  const relay = await fetch(issuer + "/spaces-callback", {
    method: "POST", headers: { Origin: pdsOrigin },
    body: new URLSearchParams({ issuer: pdsOrigin, code: "cod-fixture.value", state: "mcp-unknown" }),
  });
  assert.equal(relay.status, 400);
  const dispatch = { method: "POST", body: "{}" };
  assert.equal((await fetchPds(pdsOrigin + "/xrpc/vlpds.agent.dispatch", dispatch)).status, local ? 404 : 501);
  assert.equal((await fetch(`http://${recovery}/xrpc/vlpds.agent.dispatch`, dispatch)).status, 401);
  if (local) {
    for (const path of ["/metrics", "/oauth/authorize/sign-up", "/xrpc/com.atproto.server.createAccount", "/xrpc/vlpds.agent.provision"]) {
      assert.equal((await fetchPds(pdsOrigin + path)).status, 404);
    }
    console.log("Passed hardened startup with file-only secrets and limited TLS ingress");
  }
  console.log("Passed standalone restart, HTTPS discovery, callback relay boundaries, and private dispatch isolation");
  if (local) {
    const visible = await fetch(privatePds + "/xrpc/vlpds.agent.listAgents", {
      headers: { Authorization: `Bearer ${credentials.accessJwt}` },
    });
    assert.equal(visible.status, 200);
    assert.deepEqual((await visible.json()).agents, [{ did: binding.agent, handle: "agent.vlpds.test" }]);
    let callbackRequests = 0;
    const key = await readFile(join(directory, "issuer-key.pem"));
    clientCallback = createHttpsServer({ cert: pem, key }, (request, response) => {
      if (request.method !== "GET" || !request.url.startsWith("/client-callback?")) {
        response.writeHead(404).end();
        return;
      }
      callbackRequests++;
      response.writeHead(200, { "Content-Type": "text/html", "Cache-Control": "no-store",
        "Referrer-Policy": "no-referrer" }).end("<title>Disposable MCP callback</title>");
    });
    await new Promise((resolve, reject) =>
      clientCallback.once("error", reject).listen(Number(clientListener.split(":")[1]), "127.0.0.1", resolve));
    const redirect = `https://${clientListener}/client-callback`;
    const recoveryRequest = (operation, fields) => fetch(`http://${recovery}${grantPath}`, {
      method: "POST", headers: { Authorization: `Bearer ${serviceToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ operation, ...fields }),
    });
    const alternatePassword = randomSecret();
    const alternateHandle = "alternate.vlpds.test";
    const alternate = await fetch(privatePds + "/xrpc/com.atproto.server.createAccount", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ handle: alternateHandle, email: "alternate@example.invalid", password: alternatePassword }),
    });
    assert.equal(alternate.status, 200);
    const { did: alternateDid } = await alternate.json();
    const emptyChat = await recoveryRequest("login-start", { handle: alternateHandle });
    assert.equal(emptyChat.status, 403);
    const emptySetup = await recoveryRequest("setup-login-start", { handle: alternateHandle });
    assert.equal(emptySetup.status, draftSmoke ? 200 : 403);
    if (draftSmoke) {
      async function finishIdentity(started, handle, password, expectedDid) {
        assert.equal(started.status, 200);
        const pending = await started.json();
        await browser.navigate(pending.authorizationUrl);
        await browser.pdsConsent(pdsOrigin, handle, password, expectedDid);
        await browser.wait('document.title === "Return to Spaces preview"', "owner identity callback");
        const code = await browser.evaluate('document.querySelector("input[name=code]").value');
        const done = await recoveryRequest("login-finish", {
          issuer: pdsOrigin, state: pending.state, context: pending.context, code,
        });
        assert.equal(done.status, 200);
        const { session } = await done.json();
        return (operation) => fetch(`http://${recovery}${grantPath}`, {
          method: "POST", headers: {
            Authorization: `Bearer ${serviceToken}`, "Content-Type": "application/json",
            "X-Vlpds-Owner-Session": `Preview ${session}`,
          }, body: JSON.stringify({ operation }),
        });
      }
      const setupSession = await finishIdentity(emptySetup, alternateHandle, alternatePassword, alternateDid);
      const setupOwner = await setupSession("setup-owner");
      assert.equal(setupOwner.status, 200);
      assert.deepEqual(await setupOwner.json(), { did: alternateDid });
      assert.equal((await setupSession("owner")).status, 403);

      const chatStart = await recoveryRequest("login-start", { handle: "preview.vlpds.test" });
      const chatSession = await finishIdentity(chatStart, "preview.vlpds.test", password, did);
      assert.equal((await chatSession("owner")).status, 200);
      assert.equal((await chatSession("setup-owner")).status, 403);
      console.log("Passed zero-room setup identity consent without chat admission");
    }
    const mismatch = await recoveryRequest("login-start", { handle: "preview.vlpds.test" });
    assert.equal(mismatch.status, 200);
    const pendingLogin = await mismatch.json();
    const otherSignIn = new URL(pendingLogin.authorizationUrl);
    otherSignIn.searchParams.set("screen", "sign-in");
    await browser.navigate(otherSignIn.href);
    await browser.pdsConsent(pdsOrigin, alternateHandle, alternatePassword, alternateDid);
    await browser.wait('document.title === "Return to Spaces preview"', "alternate account callback");
    const alternateCode = await browser.evaluate('document.querySelector("input[name=code]").value');
    for (const returnedIssuer of [issuer, pdsOrigin]) {
      assert.equal((await recoveryRequest("login-finish", {
        issuer: returnedIssuer, state: pendingLogin.state, context: pendingLogin.context, code: alternateCode,
      })).status, 403);
    }

    const resource = issuer + resourcePath;
    async function authorizeClient(name, enroll, participant = 0) {
      const register = await fetch(oauth.registration_endpoint, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ client_name: name, redirect_uris: [redirect],
          token_endpoint_auth_method: "none", grant_types: ["authorization_code", "refresh_token"],
          response_types: ["code"] }),
      });
      assert.equal(register.status, 201);
      const { client_id } = await register.json();
      const verifier = randomBytes(32).toString("base64url");
      const state = randomSecret();
      const start = oauth.authorization_endpoint + "?" + new URLSearchParams({
        client_id, response_type: "code", redirect_uri: redirect, scope: "mcp:chat offline_access", resource, state,
        code_challenge: createHash("sha256").update(verifier).digest("base64url"), code_challenge_method: "S256",
      });
      const before = callbackRequests;
      const invalid = new URL(start);
      invalid.searchParams.set("redirect_uri", redirect + "-unregistered");
      const refused = await fetch(invalid, { redirect: "manual" });
      if (versioned) {
        const wrongAudience = new URL(start);
        wrongAudience.searchParams.set("resource", issuer + "/mcp");
        assert.equal((await fetch(wrongAudience, { redirect: "manual" })).status, 400);
      }
      assert.equal(refused.status, 400, "an unregistered callback must be refused before consent");
      assert.equal(refused.headers.get("Location"), null);
      await browser.navigate(start);
      await browser.wait(`Boolean(document.querySelector('form[action="/authorize"] input[name="handle"]'))`,
        "Worker owner handle form");
      assert.equal(await browser.evaluate('Boolean(document.querySelector("input[name=password]"))'), false);
      await browser.submit('form[action="/authorize"] button', { handle: "preview.vlpds.test" });
      await browser.pdsConsent(pdsOrigin, "preview.vlpds.test", password, did);
      await browser.wait('document.title === "Return to Spaces preview"', "identity-only callback");
      await browser.submit('form[action$="/spaces-callback"] button');
      await browser.wait(`document.body.textContent.includes(${JSON.stringify(binding.space)})`, "Worker binding review");
      await browser.submit('form[action="/authorize"] button', shared ? { participant } : {});
      if (enroll) {
        const selected = draftSmoke ? consentRoster.participants[participant]?.agent : agents[participant]?.did;
        const subject = shared ? agents.find(({ did }) => did === selected) : { handle: "preview.vlpds.test", password, did };
        assert.ok(subject, "The selected agent must exist in the disposable roster");
        await browser.pdsConsent(pdsOrigin, subject.handle, subject.password, subject.did);
        await browser.wait('document.title === "Return to Spaces preview"', "PDS callback relay page");
        await stop(workerProcess);
        workerProcess = startWorker();
        await ready(workerProcess, metadataPath);
        const relayBody = await browser.evaluate('Object.fromEntries(new FormData(document.querySelector("form")))');
        await browser.submit('form[action$="/spaces-callback"] button');
        await browser.wait(`location.pathname === "/spaces-callback" && document.body.textContent.includes(${JSON.stringify(binding.space)})`,
          "successful scoped enrollment");
        const replay = await fetch(issuer + "/spaces-callback", {
          method: "POST", headers: { Origin: pdsOrigin }, body: new URLSearchParams(relayBody),
        });
        assert.equal(replay.status, 400);
        await browser.submit('form[action="/authorize"] button');
      }
      const callback = new URL(await browser.wait(
        `location.href.startsWith(${JSON.stringify(redirect + "?")}) && location.href`, "MCP client callback",
      ));
      assert.equal(callbackRequests, before + 1);
      assert.equal(callback.searchParams.get("state"), state);
      assert.equal(callback.searchParams.get("iss"), issuer);
      const exchange = await fetch(oauth.token_endpoint, {
        method: "POST", body: new URLSearchParams({ client_id, grant_type: "authorization_code", code: callback.searchParams.get("code"),
          redirect_uri: redirect, code_verifier: verifier, resource }),
      });
      if (!exchange.ok) assert.fail("MCP token exchange failed: " + await exchange.text());
      const token = await exchange.json();
      assert.equal(token.resource, resource);
      return { ...token, client_id };
    }
    const participantChoice = (index) => draftSmoke
      ? consentRoster.participants.findIndex(({ agent }) => agent === agents[index].did) : index;
    let token = await authorizeClient("Standalone client A", true, participantChoice(0));
    async function rpc(method, params) {
      const reply = await fetch(resource, {
        method: "POST", headers: {
          Authorization: `Bearer ${token.access_token}`, "Content-Type": "application/json",
          Accept: "application/json, text/event-stream", "MCP-Protocol-Version": "2025-06-18",
        }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      });
      assert.equal(reply.status, 200, await reply.clone().text());
      const response = await reply.json();
      assert.equal(response.id, 1);
      assert.ok(response.result, JSON.stringify(response));
      assert.ok(!response.result.isError, JSON.stringify(response.result.structuredContent));
      return response.result;
    }
    const call = async (name, args) => (await rpc("tools/call", { name, arguments: args })).structuredContent;
    const initialized = await rpc("initialize", {
      protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "standalone-smoke", version: "1" },
    });
    assert.equal(initialized.protocolVersion, "2025-06-18");
    const listing = await rpc("tools/list", {});
    assert.deepEqual(listing.tools.map(({ name, inputSchema }) => [name, inputSchema.required]), [
      ["spaces_chat_start", []],
      ["spaces_chat_send", ["conversationId", "messageId", "text"]],
      ["spaces_chat_history", ["conversationId"]],
    ]);
    const conversationId = binding.space.split("/").at(-1);
    assert.deepEqual(await call("spaces_chat_start", {}), { conversationId });
    const args = { conversationId, messageId: "standalone", text: "Synthetic standalone preview" };
    const sent = await call("spaces_chat_send", args);
    assert.equal(sent.authorDid, shared ? agents[0].did : did);
    assert.equal(sent.messageId, args.messageId);
    assert.match(sent.cid, /^bafy/);
    await stop(activePds);
    await startPds();
    assert.deepEqual(await call("spaces_chat_send", args), sent);
    assert.deepEqual(await call("spaces_chat_history", { conversationId }), {
      conversationId, messages: [{ ...sent, text: args.text }],
    });
    const firstToken = token;
    token = await authorizeClient("Standalone client B", shared, participantChoice(1));
    if (shared) {
      assert.notEqual(agents[0].did, agents[1].did);
      assert.deepEqual(await call("spaces_chat_start", {}), { conversationId });
      const second = await call("spaces_chat_send", { ...args, messageId: "second", text: "Second agent" });
      assert.equal(second.authorDid, agents[1].did);
      for (const clientToken of [firstToken, token]) {
        const current = token;
        token = clientToken;
        const history = await call("spaces_chat_history", { conversationId });
        token = current;
        assert.deepEqual(history.messages.map(({ authorDid }) => authorDid).sort(), agents.map(({ did }) => did).sort());
      }
    }
    if (draftSmoke) {
      if (draftUi) {
        await browser.navigate(pdsOrigin + "/account/group-chat/setup/" + draftOperation);
        await browser.wait(`(() => {
          const button = Array.from(document.querySelectorAll("button")).find((button) =>
            !button.disabled && button.textContent.trim() === "Activate room");
          if (!button) return false;
          setTimeout(() => button.click(), 0);
          return true;
        })()`, "Activate room");
        await browser.wait(`location.pathname === ${JSON.stringify("/account/group-chat/" + draftOperation)} &&
          document.body.textContent.includes("Synthetic standalone preview") &&
          document.body.textContent.includes("Second agent") &&
          Boolean(document.querySelector('a[aria-current="page"][href="/account/group-chat/${draftOperation}"]'))`,
          "active room and shared history in the owner UI");
        console.log("Passed HTTPS account UI activation and shared history after both agent approvals");
      } else {
        const activate = await fetch(privatePds + "/xrpc/vlpds.groupChat.activateRoom", {
          method: "POST", headers: { Authorization: `Bearer ${credentials.accessJwt}`, "Content-Type": "application/json" },
          body: JSON.stringify({ operationId: draftOperation }),
        });
        assert.equal(activate.status, 200, await activate.clone().text());
      }
      const history = await fetch(privatePds + "/xrpc/vlpds.groupChat.getHistory?room=" + draftOperation, {
        headers: { Authorization: `Bearer ${credentials.accessJwt}` },
      });
      assert.equal(history.status, 200, await history.clone().text());
      assert.deepEqual((await history.json()).messages.map(({ authorDid }) => authorDid).sort(),
        agents.map(({ did }) => did).sort());
      const ownerHeaders = { Authorization: `Bearer ${credentials.accessJwt}` };
      const listing = await fetch(privatePds + "/xrpc/vlpds.groupChat.listRooms", { headers: ownerHeaders });
      assert.equal(listing.status, 200);
      assert.deepEqual((await listing.json()).rooms, [{ id: draftOperation, title: "Disposable HTTPS draft" }]);
      if (draftUi) {
        await browser.evaluate(`(() => {
          const input = document.querySelector("#group-message");
          const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value").set;
          setter.call(input, "Disposable owner reply");
          input.dispatchEvent(new Event("input", { bubbles: true }));
          return true;
        })()`);
        await browser.wait(`(() => {
          const button = document.querySelector("#group-message")?.form?.querySelector("button[type=submit]");
          if (!button || button.disabled) return false;
          setTimeout(() => button.click(), 0);
          return true;
        })()`, "send owner message");
        await browser.wait(`document.querySelector('[aria-label="Messages"]').textContent.includes("Disposable owner reply")`,
          "owner message in the browser thread");
      } else {
        const ownerMessage = await fetch(privatePds + "/xrpc/vlpds.groupChat.send", {
          method: "POST", headers: { ...ownerHeaders, "Content-Type": "application/json" },
          body: JSON.stringify({ room: draftOperation, messageId: "ownerreply", text: "Disposable owner reply" }),
        });
        assert.equal(ownerMessage.status, 200, await ownerMessage.clone().text());
        assert.equal((await ownerMessage.json()).authorDid, did);
      }
      const secondToken = token;
      for (const agentToken of [firstToken, secondToken]) {
        token = agentToken;
        const thread = await call("spaces_chat_history", { conversationId });
        assert.ok(thread.messages.some(({ authorDid, text }) => authorDid === did && text === "Disposable owner reply"));
        assert.deepEqual(thread.messages.map(({ authorDid }) => authorDid).sort(),
          [did, ...agents.map(({ did }) => did)].sort());
      }
      token = secondToken;
      console.log("Passed draft-backed HTTPS Worker consent, room activation and owner history for two agents");
    }
    if (shared) {
      const baseline = await call("spaces_chat_history", { conversationId, cursor: "" });
      const authors = agents.map(({ did }) => did);
      if (draftSmoke) authors.push(did);
      assert.deepEqual(baseline.messages.map(({ authorDid }) => authorDid), authors);
      assert.ok(baseline.messages.every(({ committedAt }) => Number.isFinite(Date.parse(committedAt))));
      const times = baseline.messages.map(({ committedAt }) => Date.parse(committedAt));
      assert.ok(times.slice(1).every((time, index) => times[index] <= time));
      const empty = await call("spaces_chat_history", { conversationId, cursor: baseline.nextCursor });
      assert.deepEqual(empty.messages, []);
      assert.equal(empty.nextCursor, baseline.nextCursor);
      await call("spaces_chat_send", { ...args, messageId: "incremental", text: "New message" });
      const secondToken = token;
      token = firstToken;
      const delta = await call("spaces_chat_history", { conversationId, cursor: baseline.nextCursor });
      token = secondToken;
      assert.deepEqual(delta.messages.map(({ messageId, authorDid }) => [messageId, authorDid]),
        [["incremental", agents[1].did]]);
    }
    assert.notEqual(token.client_id, firstToken.client_id);
    if (shared) {
      const survivingToken = token;
      token = await authorizeClient("Standalone repeat consent", false, participantChoice(1));
      assert.notEqual(token.client_id, survivingToken.client_id);
      assert.equal((await call("spaces_chat_send", { ...args, messageId: "repeatconsent" })).authorDid, agents[1].did);
      token = survivingToken;
    }
    // Bypass the resource-server token check with the test-only signed
    // transport to prove the PDS independently received the tombstone.
    const signerKey = await crypto.subtle.importKey("jwk", signer.jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
    const payload = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call",
      params: { name: "spaces_chat_history", arguments: { conversationId } } });
    async function signedHistory() {
      const now = Math.floor(Date.now() / 1000);
      const claims = {
        iss: signer.iss, aud: signer.aud, lxm: signer.method, iat: now, exp: now + 25,
        jti: randomBytes(16).toString("hex"), issuer, resource, owner: did, grant: firstToken.access_token.split(":")[1],
        body_sha256: createHash("sha256").update(payload).digest("hex"),
      };
      const encode = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");
      const input = encode({ typ: "JWT", alg: "ES256" }) + "." + encode(claims);
      const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, signerKey, Buffer.from(input));
      return fetch(`http://${recovery}/xrpc/${signer.method}`, {
        method: "POST", headers: { Authorization: `Bearer ${input}.${Buffer.from(signature).toString("base64url")}` },
        body: payload,
      });
    }
    assert.equal((await signedHistory()).status, 200);
    if (shared) {
      assert.equal((await fetch(issuer + "/grants", {
        method: "POST", body: new URLSearchParams({ manage: "invalid", grant: "0" }),
      })).status, 403);
      await browser.navigate(issuer + "/grants");
      await browser.wait('Boolean(document.querySelector("input[name=handle]"))', "grant-management sign-in");
      await browser.submit('form[action="/grants"] button', { handle: "preview.vlpds.test" });
      await browser.pdsConsent(pdsOrigin, "preview.vlpds.test", password, did);
      await browser.wait('document.title === "Return to Spaces preview"', "grant-management OAuth callback");
      await browser.submit('form[action$="/spaces-callback"] button');
      await browser.wait('Boolean(document.querySelector("input[name=grant]"))', "owner grant list");
      for (const [client, agent] of [[firstToken, agents[0]], [token, agents[1]]]) {
        assert.equal(await browser.evaluate(`Array.from(document.querySelectorAll("label")).some(({textContent}) =>
          textContent.includes(${JSON.stringify(client.client_id)}) &&
          textContent.includes(${JSON.stringify(agent.did)}) &&
          textContent.includes(${JSON.stringify(binding.space)}))`), true);
      }
      const selection = await browser.evaluate(`(() => {
        const rows = Array.from(document.querySelectorAll("input[name=grant]"));
        const row = rows.find((input) => input.closest("label").textContent.includes(${JSON.stringify(firstToken.client_id)}));
        row.checked = true;
        return Object.fromEntries(new FormData(row.form));
      })()`);
      await browser.submit('form[action="/grants"] button');
      await browser.wait('document.body.textContent.includes("Grant revoked.")', "owner exact-grant revocation");
      assert.equal((await fetch(issuer + "/grants", {
        method: "POST", headers: { Origin: issuer }, body: new URLSearchParams(selection),
      })).status, 400);
    } else {
      const revoke = await fetch(oauth.revocation_endpoint, { method: "POST", body: new URLSearchParams({
        client_id: firstToken.client_id, token: firstToken.refresh_token, token_type_hint: "refresh_token",
      }) });
      assert.equal(revoke.status, 200);
    }
    const beforeWorkerRestart = shared
      ? await call("spaces_chat_history", { conversationId, cursor: "" })
      : null;
    browser.close();
    await stop(workerProcess);
    workerProcess = startWorker();
    await ready(workerProcess, metadataPath);
    for (const [name, toolArguments] of [
      ["spaces_chat_history", { conversationId }],
      ["spaces_chat_send", { ...args, messageId: "revokedwrite" }],
    ]) {
      const denied = await fetch(resource, { method: "POST", headers: {
        Authorization: `Bearer ${firstToken.access_token}`, "Content-Type": "application/json",
        Accept: "application/json, text/event-stream", "MCP-Protocol-Version": "2025-06-18",
      }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call",
        params: { name, arguments: toolArguments } }),
      });
      assert.equal(denied.status, 401);
      await denied.body?.cancel();
    }
    if (shared) {
      const deniedRefresh = await fetch(oauth.token_endpoint, { method: "POST", body: new URLSearchParams({
        client_id: firstToken.client_id, grant_type: "refresh_token", refresh_token: firstToken.refresh_token, resource,
      }) });
      assert.equal(deniedRefresh.status, 400);
      assert.equal((await deniedRefresh.json()).error, "invalid_grant");
      if (draftSmoke) {
        const { client_id, refresh_token } = token;
        assert.ok(refresh_token, "The surviving connector must retain an offline grant");
        const refreshed = await fetch(oauth.token_endpoint, {
          method: "POST", body: new URLSearchParams({ client_id, grant_type: "refresh_token", refresh_token, resource }),
        });
        assert.equal(refreshed.status, 200, await refreshed.clone().text());
        token = { ...await refreshed.json(), client_id };
        assert.equal(token.resource, resource);
      }
      const checkpoint = beforeWorkerRestart.nextCursor;
      const unchanged = await call("spaces_chat_history", { conversationId, cursor: checkpoint });
      assert.deepEqual(unchanged.messages, []);
      assert.equal(unchanged.nextCursor, checkpoint);
      await call("spaces_chat_send", { ...args, messageId: "afterworkerrestart" });
      const resumed = await call("spaces_chat_history", { conversationId, cursor: checkpoint });
      assert.deepEqual(resumed.messages.map(({ messageId, authorDid }) => [messageId, authorDid]),
        [["afterworkerrestart", agents[1].did]]);
      const history = await call("spaces_chat_history", { conversationId });
      assert.ok(history.messages.some(({ authorDid }) => authorDid === agents[0].did));
      assert.ok(history.messages.some(({ authorDid }) => authorDid === agents[1].did));
      if (draftSmoke) {
        assert.ok(history.messages.some(({ authorDid, text }) => authorDid === did && text === "Disposable owner reply"));
        console.log("Passed surviving connector refresh and exact-room history after restart and peer revocation");
      }
    }
    let privateStatus;
    for (let attempt = 0; attempt < 30 && privateStatus !== 401; attempt++) {
      const response = await signedHistory();
      privateStatus = response.status;
      await response.body?.cancel();
      if (privateStatus !== 401) await delay(200);
    }
    assert.equal(privateStatus, 401, "private PDS must deny the revoked issuer grant");

    if (shared) {
      const surviving = await call("spaces_chat_send", { ...args, messageId: "afterrevoke", text: "Still authorized" });
      assert.equal(surviving.authorDid, agents[1].did);
      if (removeHistoricalMember) {
        const removed = await removeHistoricalMember();
        assert.equal(removed.status, 200, await removed.clone().text());
        const history = await call("spaces_chat_history", { conversationId });
        assert.ok(!history.messages.some(({ authorDid }) => authorDid === agents[0].did));
        assert.ok(history.messages.some(({ authorDid }) => authorDid === agents[1].did));
        console.log("Passed historical author exclusion after current Space membership removal");
      }
      console.log("Passed two HTTPS agent authors, shared history and independent grant revocation");
    } else {
      assert.deepEqual(await call("spaces_chat_history", { conversationId }), {
        conversationId, messages: [{ ...sent, text: args.text }],
      });
    }
    console.log("Passed native preview sign-in, wrong issuer and DID rejection, and independent MCP revocation reconciled to private PDS after Worker restart");
    console.log("Passed real Chrome consent, one-time scoped callback, signed standalone HTTPS send, PDS restart, retry and history");
  }
} finally {
  for (const child of processes.reverse()) await stop(child);
  for (const server of [clientCallback, pdsProxy]) {
    if (!server?.listening) continue;
    await new Promise((resolve) => {
      server.close(resolve);
      server.closeAllConnections();
    });
  }
  for (const socket of sockets) if (socket.listening) socket.close();
  await rm(directory, { recursive: true, force: true });
}

# pds.crate.social on Cloudflare Containers

This deployment targets one always-running PDS with Spaces enabled, backed by R2.
It is experimental until the live acceptance checks below pass. `ENABLED=false`
keeps the deployment from starting a container before preflight is complete.

## Current deployment (November 6, 2026)

The live deployment uses the Git-ignored `.wrangler/deployment.json`, with
`ENABLED=true`, an operator SSH public key, and the CI-tested image pinned to:

`registry.cloudflare.com/adf874842159d9b3330e115c709d28fd/vlpds@sha256:5a7f2728d0304ff391276ad7c43fa1a16fd92bf59d31eec18ed9c1bc0deda63b`

The image was exported by CI run `42261323694` from commit `719a52e`.
For Worker-only changes, deploy with
`npx wrangler deploy --config .wrangler/deployment.json` from this directory.
The default `wrangler.jsonc` remains a disabled build-from-source template;
using it directly would disable the live service and omit operator SSH access.
Never upload `.dev.vars` wholesale: it includes the local-only DNS token.
The recovery private key is in the separate private backup and never uploaded.

### Manual GitHub Actions deployment and rollback

The **Deploy Cloudflare PDS** action builds this revision's image and deploys
the Worker using the live configuration, then gracefully replaces the running
container and checks its image and public health. It does **not** use the
disabled tracked `wrangler.jsonc` template. Set it up before running:

1. Create a random 32-byte hex token (`openssl rand -hex 32`). Add it as the
   `DEPLOY_TOKEN` secret on the **existing live** `crate-pds` Worker through
   Cloudflare's dashboard or its [Worker secret API](https://developers.cloudflare.com/api/resources/workers/subresources/scripts/subresources/secrets/methods/update/).
   Do not run `wrangler secret put` from an older checkout: it can publish
   stale Worker code or settings. Store the same value in the GitHub
   `production` environment secret `VLPDS_DEPLOY_TOKEN`. This adds a narrowly
   scoped restart/status endpoint on `admin.crate.social`, not on the public PDS.
   The endpoint becomes available after the first workflow deployment. Keep
   this token separate from the PDS admin token.
2. Add `CLOUDFLARE_ACCOUNT_ID`, `CLOUDFLARE_API_TOKEN` (a token scoped to this
   account with **Workers Editor** on the existing `crate-pds` Worker,
   **Workers Containers Write** for the account, and **Zone Workers Routes
   Write** on `crate.social` if Wrangler manages its routes; the legacy
   Workers Scripts Edit permission corresponds to Workers Editor), and
   `VLPDS_CLOUDFLARE_CONFIG_JSON` as GitHub `production` environment secrets.
   For the last value use the **entire current** Git-ignored
   `.wrangler/deployment.json` (not the tracked template). Do not include
   `.dev.vars` or copy its local DNS token. Keep the configuration secret in
   sync with intentional live route, SSH key and Worker-var changes. Require
   reviewers and restrict the environment to `main` before granting access.
3. Merge the workflow and use **Actions → Deploy Cloudflare PDS → Run workflow**
   on `main`, `operation: deploy`, leaving `rollback_image` blank. The workflow
   runs tests, builds/uploads the named image, deploys the Worker, sends SIGTERM
   to the old container (durable-object scheduling does not roll it automatically), and verifies the new running
   digest plus `/xrpc/_health`. Save the resulting digest from the run summary.

For rollback, run the same action with `operation: rollback` and the **previous
known-good Cloudflare registry digest** from a successful run (for the first
run, record the image in the current deployment notes). This changes the image
map and gracefully restarts the container; it does not roll back data, Worker
code, secrets, or incompatible feature-level migrations. The workflow never
rolls back automatically on failed verification: inspect the failure and choose
an earlier compatible image explicitly. Keep the offline KEK/PLC backups.

**Important:** the current deployment configuration and Worker secrets are not
in Git. A GitHub runner cannot infer them from this repository. Do not run this
action until the production environment has the *actual* live configuration
and credentials; no production deployment was performed while adding it.

The private container hop uses HTTP as required by Cloudflare's container API;
public requests use HTTPS, with the original host and forwarded scheme retained.

## Design

All requests use the Durable Object named `crate-pds-single`. Never change that
name, the Worker name, or its binding/migration to deploy an upgrade against the
same R2 prefix. The `durable_object` scheduling policy gives that object lifecycle
control; it does not support `max_instances`. A five-minute alarm maintains a
one-hour inactivity timeout and restarts a stopped process. Cloudflare can still
interrupt an instance. The PDS's leases protect storage during recovery.

The image is built from this checkout for linux/amd64. Wrangler resolves it to a
digest in Cloudflare's registry. Uploading a new Worker image map does **not**
replace a running container. An upgrade requires a deliberate SIGTERM, observing
exit, then starting the updated image on the same Durable Object. Do not deploy
another Worker against the same bucket/prefix as an upgrade strategy.

The Worker streams request/response bodies and WebSocket upgrades. It denies
admin, metrics, internal and debug endpoints; handle subdomains serve only
`/.well-known/atproto-did`. Public clients cannot supply operator/proxy headers.
The PDS does not yet trust a proxy CIDR: verify the container peer address before
setting `VLPDS_TRUSTED_PROXIES`, otherwise rate limits may group clients together.

## Cloudflare inputs

- Account ID; Workers Paid, Containers, and R2 enabled.
- Wrangler login (`npx wrangler login` here), or a locally stored API token with
  the permissions Wrangler reports for Workers, Containers/registry, Durable
  Objects, and the crate.social zone. Do not put credentials in tracked files.
- R2 bucket `crate-pds`, prefix `crate`; abort incomplete multipart uploads
  after one day. Bucket-scoped S3 object read/write credentials, not an R2 binding:
  vlpds needs the S3 conditional-write semantics tested by its bucket probe.
- Proxied DNS records for `pds.crate.social` and `*.crate.social`, with Worker routes
  in wrangler.jsonc. Unlike the VPS instructions these must reach the Worker.
  The existing Universal SSL certificate covers `pds.crate.social` and single-label
  handles such as `ada.crate.social`. The wildcard Worker route matches only
  `/.well-known/atproto-did`, leaving other website and app paths unchanged.
- A verified sender and Cloudflare Email Sending API token/URL. This version
  requires mail settings before startup; an SMTP adapter can replace them.
- An operator access method before opening signups: separate Access-protected
  admin routing with verified JWTs, or authenticated container exec. The public
  Worker deliberately has no admin exception. Do not temporarily expose admin.

For Free/Pro zones, the incoming request-body cap is normally 100 MB, independent
of Workers Paid. Check the actual zone plan and test large public/Spaces repo
imports and blob uploads before choosing an account to migrate. Streaming does
not bypass Cloudflare's cap. Outbound-handler limits also apply if introduced.

## Secrets and preflight

Keep an offline backup of the KEK, PLC rotation private key, and operator recovery
private key before creating or migrating accounts. Keep the recovery private key
off the server; only its did:key is configured. Generate three independent
32-byte hex values for JWT_SECRET, ADMIN_TOKEN and INTERNAL_TOKEN, and a fourth
for KEK. Generate the secp256k1 PLC key with vlpds tooling, not arbitrary text.
The Worker passes the raw PLC key using the supported
`VLPDS_PLC_ROTATION_KEY_K256_PRIVATE_KEY_HEX` variable. A wrapped PLC key cannot be
used in that variable; it requires the file-based configuration instead.

Set Worker secrets with `npx wrangler secret put NAME` (interactive input) or
`secret bulk` from a local mode-0600 file outside the repository:

```
CF_ACCOUNT_ID
S3_ACCESS_KEY
S3_SECRET_KEY
JWT_SECRET
ADMIN_TOKEN
INTERNAL_TOKEN
KEK
PLC_ROTATION_KEY_HEX
PLC_RECOVERY_DID_KEY
EMAIL_FROM_ADDRESS
EMAIL_API_URL
EMAIL_API_TOKEN
```

Use the final image and a local protected environment file to run
`vlpds-bucket-probe` against the bucket. Require its `SAFE for vlpds` result. Run
`node check-memory.mjs --docker <image>` with the shared deployment flags. The Worker budgets 3072 MiB in
standard-3 (8 GiB memory, 16 GB disk), and uses a 1024 MiB ephemeral disk cache.
No data is stored durably on container disk.

```
npm ci
npm test
npm run typecheck
npm run dry-run       # Worker bundle and configuration, no container build
npm run image-check   # Build the Linux image too (Docker required)
```

Only after the bucket probe, key backups, email and operator access are verified,
set `ENABLED` to `true` and run `npm run deploy`. Creating the deployment incurs
charges. At November 5 rates, standard-3 running 730 hours costs about $55/month
for memory and disk after included usage, plus the $5 Workers plan, active CPU,
Workers/Durable Objects, logs and network costs. No paid resources have been
created merely by adding these files.

## Acceptance before account migration

1. `describeServer`, `/.well-known/did.json`, and `/xrpc/_health` respond correctly.
2. Admin/metrics/internal/debug paths and encoded variants return 404 publicly.
3. Lease status is valid, shards owned is 1/1; restart and crash recovery preserve
   data and do not run concurrent PDS processes for the prefix.
4. Real handle subdomain TLS works; unknown handles return 404.
5. Subscribe to the firehose through the Worker and observe events, including
   after an idle period and a container restart. Verify relay reconnection.
6. Public and Spaces exports/imports round-trip through the production route,
   including representative large archives and blobs near the plan's limit.
7. Email delivery and protected operator access work. Create an invite using
   authenticated operator access. Leave signups invite-only.
8. Migrate a throwaway account first. Save its recovery key and backup; compare
   repo/blob counts and external profile/handle resolution, then request relay
   crawl. Set crawlers for restart announcements after that check.
9. Move real accounts one at a time only after the test migration passes. Each
   user's identity switch and recovery-key backup must be handled with them.

## Sources

- https://developers.cloudflare.com/containers/api/durable-object-container/
- https://developers.cloudflare.com/containers/configuration/scheduling-policy/
- https://developers.cloudflare.com/containers/platform/pricing/
- https://developers.cloudflare.com/workers/platform/limits/
- https://developers.cloudflare.com/ssl/edge-certificates/universal-ssl/limitations/
- ../../docs/operations/deploy.md
- ../../docs/migration.md

## Atmosphere operator login

The optional Worker gateway serves a separate `ADMIN_HOST` (the deployment uses
`admin.crate.social`) and permits only `OPERATOR_DID`
(`did:plc:4hodhjl2kposuchzvpiviwps`, resolved from `brittanyellich.com`). Configure
both variables and a route for `admin.crate.social/*`. Keep the public PDS route
and the existing Durable Object name unchanged. No container restart is needed.
The tracked template leaves this gateway unconfigured.

The official platform-neutral AT Protocol OAuth client performs PKCE, DPoP and
issuer/subject validation. Login always targets the configured DID, and the
callback checks that DID again. A one-use, ten-minute browser-bound flow creates
an opaque eight-hour session stored in Durable Object storage. Cookies are
Secure, HttpOnly, host-only and SameSite=Lax. OAuth account access tokens are not
retained. Visit the admin hostname's `/` page to sign out and revoke the session.
Removing/changing OPERATOR_DID revokes access for existing sessions immediately.

The gateway forwards only console assets and `vlpds.admin.*` calls. Every API
request requires same-origin Fetch Metadata; writes also require the exact
Origin. It removes browser cookies and supplies the existing admin token only on
the private container hop. Public admin endpoints remain blocked. The gateway
answers `getSession` in the existing UI's proxy format. **The underlying PDS audit
log still records token authentication**, not verified proxy identity: this
bridge does not enable the separate PDS admin listener. Audit actor text remains
operator-supplied. This deployment supports one operator DID.

Worker invocation logging is disabled to avoid retaining OAuth callback codes in
request URLs. Gateway errors return generic messages and do not log SDK exception
payloads. Do not enable request-URL logging on the callback route.

`npm audit` reports the current SDK's transitive Zod 3 dependency under
GHSA-mrhx-c7xc-m3w5 (unbounded validation of oversized collections); no compatible
SDK upgrade is currently offered. The gateway bounds all remote OAuth JSON to
64 KiB, 128 entries per collection, 2,048 nodes and depth 20 **before** SDK
validation. Fetches require HTTPS, reject redirects and time out after 15 seconds.
These are mitigations, not an upstream dependency fix. Revisit when the SDK ships
a compatible patched validator. Login initiation is rate-limited server-wide to
one attempt per five seconds; this can temporarily throttle legitimate logins.

Validation: `npm test`, `npm run typecheck`, `npm run dry-run`, plus the bundled
Worker in Miniflare/workerd. End-to-end acceptance requires the operator's real
OAuth consent; do not treat mocked callback tests as that acceptance.

The install hook applies one checked compatibility change to
`@atproto-labs/fetch`: construct requests with `redirect: manual`, because workerd
rejects `redirect: error` before calling the fetch adapter. The gateway adapter
then rejects every 3xx response, preserving the no-redirect requirement. The
patch fails installation if the expected upstream code changes. Run
`npm run test:runtime` after dependency upgrades. To additionally initiate a real
OAuth flow against the deployed metadata (without signing in), run that command
with `OPERATOR_LIVE_TEST=1`; it asserts a 303 without printing cookies or URLs.

Browser forms use `Referrer-Policy: strict-origin`: `no-referrer` causes browsers
to omit the origin required by CSRF checks. The login page CSP permits form
redirects only to itself and `https://bsky.social`, the current operator OAuth
authorization origin. If the operator moves to another authorization server,
review and update this explicit origin rather than allowing all HTTPS sites.

### Fresh Space credentials rejected as future-issued

Check the verifier clock before changing JWT validation. The public Date header can reflect the edge. From a time-synchronized host, run `node scripts/check-origin-clock.mjs` in this directory. It makes one anonymous describeServer request. Only the first counted request of a new rate-limit window is conclusive. The fixed window and Space verifier use the same system clock. Positive lag means the container is behind. The bounds include one second of rounding and the request duration.

Exit 0 means the measured range is within five seconds, 1 means it is wholly outside tolerance, and 2 means inconclusive. If drift is confirmed, check host time synchronization or arrange a guarded restart of the current image. Verify the clock again and retest a freshly minted credential from a separate authority. Preserve expiry, signature and revocation checks. Do not log credentials.

For an approved maintenance restart, use **Complete a published PDS deployment** from main with the exact digest, revision and UI asset from the last verified deployment and select **restart_current**. This mode refuses to switch versions. It checks the public revision and UI and reads running and desired image state again before the single restart request. Leave it unchecked for regular deployment completion.

### Concurrent vault reads

The base build leaves vault access disabled. With owner authorization choose
the ordinary PDS runtime and `mcp-vault-page` for the combined build. Keep
the existing approved public reader in `mcp_read_did` if public profile
access should continue. A metadata-only build uses `mcp-vault-list`.
The public DID never grants access to a vault.

Configure the review roster as an encrypted Worker binding named
`MCP_VAULT_AGENTS`. Use 1–128 comma-separated agent PLC DIDs without spaces.
Include every agent whose password is accessible on the shared Mac, even
those without vault approvals. A vault with an outside reader or writer is
ineligible. Roster changes require a reviewed, owner-authorized deployment.
An absent or malformed roster or audit key stops the selected vault runtime
at startup. A syntactically valid but incomplete roster cannot be detected
automatically. In a base build the roster-based restriction on ordinary
web-client vault grants is absent. Inspect existing grants and memberships
before switching modes. Listing a DID does not issue a grant. For this shared
Mac pilot use only owner-controlled vaults and obtain the principal's explicit
approval before considering any agent-owned vault.

The owner also supplies the encrypted Worker secret `MCP_VAULT_AUDIT_KEY`,
generated privately as 32 independent random bytes encoded in hex. Keep it
outside agent-readable accounts, logs, build inputs and shell histories.
Never reuse a storage or signing key. The v2 Worker ignores the old
`MCP_VAULT_CARD`. Each owner manages individual approvals at
`/account/vault-approval`. Adding or withdrawing a pair requires no
redeployment. Existing v1 approvals do not transfer.

Verify the mailer, verified owner inbox, trusted proxy, log redaction and
[activation checks](../../tools/fieldnotes-vault-access.md) before using real
data. Check that ordinary public profile access still works during the
trial. Withdraw approvals and revoke OAuth grants before changing builds
or rotating secrets. Switching the build alone does not revoke sessions.
A forward base deployment with the approved public DID restores public-only
service. Rollback does not accept the public DID.

#### Preflight and recovery for each roster change

1. Before publishing, compare the full proposed roster privately with the
   inventory of all agents with password access on the Mac. Confirm each
   identity independently. Exclude the owner’s own DID. Remove duplicates
   before counting the 1–128 entries. Each must be
   `did:plc:` followed by exactly 24 lowercase letters or digits 2–7.
   Separate entries with a single comma, without spaces or a trailing newline.
   Confirm the audit key is 64 hexadecimal characters and nonzero. Never
   print either binding. If the protected values cannot be verified, stop.
2. Record the last known good Worker version, matching image digest, public
   DID and protected binding versions. Confirm the owner can restore them.
   Keep the prior roster available privately. Coordinate a recovery window
   with the owner. Invalid configuration can prevent **the entire PDS**
   from starting, including ordinary public access. A warm container can
   mask that problem until the next cold start.
3. After the authorized update, verify a fresh start, image digest, health
   SHA, public profile read and the owner approval list. Stop the rollout
   if any check fails. Do not create new grants while investigating.
4. For a bad binding, restore the last verified binding set with owner
   authorization and start a fresh instance of the matching release.
   Repeat all checks. If the prior release is needed, obtain approval
   to restore its matching Worker and image as well. Never rely on an
   image-only rollback to repair Worker bindings. If public-only recovery
   is necessary, account for the missing roster enforcement described above.

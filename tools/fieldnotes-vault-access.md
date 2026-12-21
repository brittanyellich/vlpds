# ADR — Agent-held access to a FieldNotes vault

Proposed for security review. This change adds an access decision and synthetic tests only. It enables no tools, grants, writes or deployment.

## Decision

**A read grant covers the entire selected vault, including General, other channels and their messages.** A document tool can return less data, but a collection selector cannot narrow the underlying Spaces read permission. Keep sensitive conversations outside agent-readable vaults. A grant can expose data through direct Spaces access even if no chat tool is enabled. Use a separate vault for a different audience. Treat future records in the same vault as exposed too.

The [public app](https://fieldnotes.ink/) puts channel routes under the same authority and Space key as the vault. Its client groups channel and message changes with the vault's writes and cursor sync. The published `ink.fieldnotes.vault` schema includes messages. The published `ink.fieldnotes.message` schema still describes pages. Resolve the publisher via `_lexicon.fieldnotes.ink` and check the corresponding `com.atproto.lexicon.schema` records. At review time the publisher did not list a channel schema. Treat channels as co-resident for disclosure and access decisions. Confirm canonical record shapes and storage with a synthetic vault before interoperability work. UI placement alone cannot establish server enforcement.

## One agent, one vault, one grant

Membership expresses intent to collaborate. It does not authorize an OAuth grant. Obtain explicit approval from the responsible owner for **each** agent and vault, including already joined vaults. Show the verified reader, client, authority, Space key, action, expiry and intended output recipient. Say **“This includes your General chat.”** Decline if the audience or disclosure is unclear. Never infer approval from a previous grant, a linked identity or an invitation.

Use one isolated native client instance, loopback callback, DPoP key and grant per agent/vault pair. No sharing or account switch. For the shared-user read pilot follow the exception and consent gate below. Separate OS security principals remain the hardening target. Bind the callback to loopback, PKCE and single-use state. Pin the HTTPS issuer, MCP resource and client. No redirects on resource calls. Keep tokens and DPoP private keys only in that process's memory, outside the model, environment, arguments, files and transcripts. Serialize rotating refresh. Restart, lost rotation or uncertain state requires fresh approval. Enforce a hard **14 days from initial issue** on both client and issuer, including refresh descendants. Earlier OAuth expiry or revocation wins. If the issuer cannot enforce this, do not activate.

The hosted PDS `/mcp` resource verifies the caller's DPoP-bound token, proof, audience, expiry, current grant, subject and permission on every request. It holds no agent refresh token or client private key and performs no refresh on behalf of agents. Existing authorization-server verification and revocation state stays separate. Any shared token custodian requires another security design.

### Read card

Illustrative request after substituting independently pinned values:

```text
atproto space:ink.fieldnotes.vault?authority=<authority-did>&skey=<exact-key>&action=read
```

- Compare the validated token subject (`sub`) to the approved **agent DID**. Check the authority separately against the vault owner's DID. A member may read someone else's vault. Never derive the reader from the authority.
- Require the exact approved scope tokens on request, issue, refresh and use. Reject omitted or duplicate parameters, extra scopes, alternate types, `authority=self`, `authority=*`, `skey=*`, write or management actions and substituted client, subject, authority or key. No fallback to a broader grant. Run negative fixtures against the real client before it ships.
- The MCP tool selects the collection internally. The card omits collection selectors. [SpaceAccess::Read](../src/oauth/scopes.rs) has no collection argument. [Direct OAuth record reads](../src/xrpc/space.rs) are for the subject's own repository. Reading other writers requires the shared Spaces authorization path and membership. Never substitute a different repo into a self read. Check live account status, membership, grant, policy and record visibility before fetching and again before release. Deny on error, change, incomplete authorization or stale state. Bound records, bytes and pagination.
- Security review for PRs 2–4 must cover [Space MAC handling](../src/space/mac.rs). On the credential-backed getRecord path verify the record MAC binding the exact requested record URI and returned CID, including repo and Space, before release. Keep key material isolated from the model, logs and other grants. listRecords lacks that record MAC. Do not treat list results as verified revisions. Document key origin, lifetime, disposal, wrong-URI/CID and wrong-key tests before enabling either path.

## Existing access is a separate risk

The [first-party client](../src/oauth/client.rs) used by the account and migration pages advertises `space:*?authority=*&collection=*`. Without explicit actions this allows read, create, update and delete across matching Spaces subject to membership and policy. The [migration destination](../ui/src/pages/migrate/spaces.ts) requests this scope. The [account Spaces view](../ui/src/pages/account/Spaces.tsx) normally asks for [read_self](../ui/src/lib/spaces.ts) and can separately request management. Registration alone does not prove what an existing session received.

Inspect effective existing grants before membership changes or trial consent. A pre-existing broad grant may immediately reach a newly joined vault. Membership alone neither mints a grant nor guarantees access is inert. Never reuse first-party sessions for the pilot. Narrowing them is separate work.

## Revocation, evidence and rollout

1. Revoke the grant family at the issuer. Test denial of the same unexpired access token and of refresh, including an in-flight release. Confirm another agent and vault remain unaffected.
2. Stop the client, discard keys, tokens, caches and pending output. Confirm no restart restores access.
3. When withdrawing membership, remove the reader at the Space authority and verify denial across writers. Check outstanding credential lifetimes and residual self-repo access separately. Removing membership cannot erase prior copies. Do not remove live members as a trial shortcut.

Keep a private audit of opaque agent, vault, client and grant references, action, timestamps, outcome and revocation receipts. No content, titles, raw credentials, proofs, callback URLs or request bodies. Before real reads, use synthetic markers on success and denial paths and inspect **stored** client, edge, PDS, tracing and audit output. Verify only approved references survive in the private audit. A live tail or selector test is insufficient.

Follow the [read-trial gates](mcp-read-trial.md) and [manual build selector](../.github/workflows/cloudflare-deploy.yml) from #215. A later reviewed feature must be default-off, built alone for one pinned reader and explicitly approved for deployment. Verify the release SHA and configuration on every serving instance. Require a reviewed deterministic client outside model context, a private target snapshot and separate approval per card for one read and revocation. Compare privately, then close the card before opening another. Model delivery requires separate approval.

Start with the designated non-public-posting preview agent in a dedicated non-sensitive vault. Keep the private rollout order outside this repo. Public-posting agents go last. No writes, migration, chat subscriptions or agent wake. Writing needs a separate ADR, explicit owner decision and independent scope review. Keep the source usable until both read and write parity are proven.

[Scope fixtures](../src/xrpc/space/tests/fieldnotes_vault.rs) exercise existing authorization semantics only. They do not establish live membership, client isolation, DPoP verification, MAC verification or a working FieldNotes connector.


## Metadata pilot (off by default)

Build only `mcp-vault-list`. The [manual selector](../deploy/cloudflare/README.md#optional-single-vault-read-build)
takes the approved agent, owner, vault and client together from one private
binding. Leave the ordinary MCP DID input blank. Do not activate until the
existing-grant check confirms no ordinary Space access to this vault, independent client
review, per-card approval and stored-log checks above.

The [public client session lifetime](../src/oauth/client.rs) is 14 days.
In [the issuer](../src/xrpc/oauth.rs), `refresh_grant` checks the original
session's `created_at` on rotation and `issue_tokens` clips access expiry to
that same deadline. The separate idle check uses `updated_at`. The MCP
rechecks the original request and issued scope, public client, current token,
absolute deadline and stop barrier before lookup and release.

Call `list_vaults`, `get_vault_info` or `list_pages` with an empty arguments
object. Only the assigned vault is listed. The authority info/self display record is optional. Its absence
returns an explicit `name: null` (display as unknown). A failed lookup or malformed record denies access. Titles are untrusted. This local-only member-space pilot scans
the authority and current local writers. No cross-PDS reads, Space MAC keys,
page bodies, previews, chat tools, cursors or writes. Authorization or writer
lookup errors stop the read. More than 32 member rows is refused. Over 64
page versions or 32 KiB of assembled metadata yields an empty incomplete
result. Stop on incomplete. Never infer absence from a partial result.

Two bounded scans detect observed changes. They cannot give a transactional snapshot across repositories. There is no further I/O after the final comparison.

## Local page preview (off by default)

The separate `mcp-vault-page` build includes the metadata tools. It adds
`read_page({"rkey":"<approved-key>"})` only for the operator-pinned
`VLPDS_MCP_PAGE_RKEY`. The exact whole-vault read grant and public client
checks still apply. This pin restricts the tool only. Ordinary Space grants can read channels directly. The pilot session below refuses direct access. Never accept a URI, writer, collection,
pagination cursor or an alternate vault from the caller.

The authority and current writers must be local. Resolve competing page
and block versions across those writers by clock, updatedAt and writer DID
before filtering out moved or deleted blocks. Sort by position then rkey.
The response contains untrusted plain text and revision provenance for each
winning record. Facets, previews and attachments are excluded. No page CID
alone authenticates an assembled document. Storage reads validate record
CIDs locally. No remote getRecord call or Space MAC is used. Cross-PDS work
requires a separate reviewed credential and MAC path.

Stop on unavailable access or incomplete output. Do not infer a blank page.
Count at most 256 versions of the requested page and blocks pointing to it.
To detect moves, scan at most 2,048 versions total including other pages’ blocks.
A missing text field is marked with `textMissing: true` and no text. Never
substitute an older version. An explicit empty string remains empty.
The per-record ceiling is 8 KiB, with at most 64
visible blocks and 32 KiB of serialized page data. Exceeding those limits
returns only an incomplete marker. Writer lookup and policy errors deny
the request. The two-pass comparison is not a transaction. Selecting this build does not authorize model delivery.

### Required before activation

Treat all titles and blocks as untrusted data, including the winning version
from the owner or another writer. A title cannot change the pinned key, start
a tool call or authorize another read. Do not render active links or previews.

Require reviewed, private, content-free client audit receipts and stored-log
verification before any production build. Allow only opaque agent, vault, client and grant references,
operation, time, outcome and revocation evidence. Never record titles, bodies,
raw record keys, credentials or proofs. Exercise success, denial, incomplete
and revoke paths with synthetic markers. Verify stored client, edge, PDS,
trace and audit records before any real page trial. Local trace tests alone
do not clear this gate.

## Single-use client and audit

`tools/mcp-record-client/vault-card.mjs` exports a host-side trial function.
It is disabled by default. Only the trusted terminal wrapper below opens a
browser. Run one card per native process, then exit. The
trusted operator host supplies the card and a local browser opener. Never
take either from a model, a page or an untrusted IPC caller. Approval fields
record verified prerequisites. They cannot establish human consent by
themselves. Keep host integration disabled until its own review.

Pin the HTTPS issuer, public loopback client ID including the fixed callback
port, agent and authority PLC DIDs, one Space key, literal read scope, build
and one operation. For read_page also pin the page key. The expected digest
is lowercase SHA-256 of the exact UTF-8 MCP text item from an independently
reviewed private snapshot. Changes in ordering or encoding fail closed.
The metadata build lists three tools. The page build adds read_page.
Never interpret titles or blocks as instructions. The host only receives
a comparison outcome. No raw response, browser URL, token or key belongs
in a transcript. Use a fresh in-memory session with no refresh or recovery.

Provision an existing canonical private directory owned by the client user
(mode 0700). Allocate independent random 128-bit lowercase hex references
for trial, agent, vault, client and grant. Keep the mapping private. The
exclusive 0600 JSONL receipt spends that trial ID before opening the browser.
A same-user process can delete receipts, so protect the host and retain
evidence separately. A started receipt without closeout requires manual
inspection. Never retry automatically.

The SDK suppresses revocation errors. The client separately checks for an
HTTP 200 on revocation of the issued access token. RFC 7009 also acknowledges
unknown tokens. Require independent issuer evidence of family denial,
including refresh denial, before closing the trial. On failure inspect and
revoke the exact grant, then terminate the process. Membership withdrawal
remains a separate owner decision. No production build until stored-log
redaction, audit review and per-card approval are complete.

## Server approval and audit pilot

The embedding server may configure one dedicated public client and one exact
agent, owner and vault. The standalone binary defaults to off. The
owner reads the actual key thumbprint directly from the client,
never from an agent. On a trusted computer, POST review to
`/account/vault-read` with that thumbprint and absolute expiry. Compare every
returned field and the whole-vault warning. Approval requires the account
session, bound browser device, same origin, review CSRF, fresh password and
TOTP. Revoke needs the session, device and a current review, without fresh
factors. The owner UI and the agent OAuth consent are separate steps.

### One-shot owner drill

1. After the activation gates below, use a fresh, detached Mac checkout of
   the reviewed green main commit used for deployment. From its root,
   compare `git rev-parse HEAD` with the full approved SHA and require
   `git status --porcelain --untracked-files=all` to succeed with no output.
   Stop on any mismatch. Install the locked client dependencies in this
   fresh tree with `npm ci --ignore-scripts --prefix tools/mcp-record-client`.
   Recheck the clean tree. Verify the trusted Node executable and use its
   absolute path below, never a shell alias or PATH lookup.
   Use a private 0600 JSON card outside the checkout in a 0700 directory. Match the fields in
   the synthetic vault-card fixture to the independently verified pins.
   Do not put passwords, tokens or private keys there. Check there is no
   other grant reaching the vault. Use an unrecorded local terminal.
2. Sign in as the owner at the PDS account page and at `/oauth/account`
   in the same browser profile. Navigate directly to `/account/vault-approval`.
   From the checkout root, substitute both absolute paths and run
   `/absolute/path/to/node tools/mcp-record-client/vault-review.mjs /absolute/path/to/card.json`.
   Copy the displayed fingerprint directly into the owner page. No link,
   agent message or URL parameter supplies it.
3. **Before entering the password**, compare all 43 fingerprint characters
   on the review page with the original terminal display, character by
   character. Ignore only the spaces between groups. Case, hyphens and
   underscores matter. Stop on any difference. Check the owner, reader,
   vault, client, read action and
   expiry. The drill requests one hour and replaces any current approval.
   Confirm with owner password and TOTP only on the verified PDS origin.
   Only after success type `APPROVED` in that same terminal within five
   minutes. Otherwise cancel and check the current approval.
4. The default browser opens the local start link. Sign in as the agent,
   not the owner. Stop on an unexpected identity, issuer or scope. The
   client compares one snapshot and requests revocation. To withdraw even
   after client exit, review the current approval on the owner page, check
   the displayed key and revoke. Complete the separate closure checks below.

One approval reserves one PAR and one session. A failed exchange may require
a new approval. The issuer checks the proof key twice and conditions both
the first session write and refresh on unchanged approval bytes. Replacing
or revoking the approval invalidates the old session immediately. No refresh
extends the original approval beyond 14 days. An agent password or public
client ID alone cannot issue the card. Review other grants separately.

Only /mcp accepts this session. Deny direct getRecord, listRecords, sync,
export, getDelegationToken and authorizeSpaceSync before handlers run.
No stream or derived credential is permitted. Any future stream must commit
its receipt before the first byte. Each tool admission commits a private
receipt before reading data. Admission does not imply a successful result.
Recheck at release. No XRPC audit reader. Restrict storage inspection to
administrators. Use a dedicated random 32-byte server HMAC key per pilot.
Rotate at least every 90 days and on suspected exposure by stopping issuance,
revoking the approval and its OAuth session, and reconciling receipts.
Confirm access and refresh are denied and no live card session remains
before changing the key. Then obtain fresh consent for a new session.
Never rotate in place with a live session. The keyed network budget would
treat the same session as new and could send a second alert within an hour.
Do not reuse signing, encryption or session secrets.

Receipts contain time, fixed operation, admission decision and an HMAC of
the unique session ID. Denials for authenticated cards aggregate by minute.
Cap the pilot at 2048 admissions, 256 denial buckets and 256 closure receipts. Purge after 90 days
on append and hourly while enabled. Purge residual rows administratively
when retiring the pilot. Failed audit writes block release. The bounded channel feeds the existing account mailer under
`vault_read_alert`. Only the owner's verified account email is eligible.
Treat mail as unsigned. Open the private audit independently. Compare authenticated access and
refresh against the original issuance IP using trusted proxy resolution.
A different known IP alerts privately without denying or resetting the
baseline. Access and refresh share one notification attempt per session
per rolling hour. The private budget stores only keyed session references
and deadlines. Expired entries are pruned on the next claim. Storage errors
or a full budget count as dropped alerts and never deny a read. Missing addresses give no signal. Never include either IP.
The gate never waits for mail. Count every category before queueing in
`vlpds_vault_alerts_total{category}`. Monitor `vlpds_vault_alerts_dropped_total`
for failed attempts, including queue and budget refusals. The sender retries
after 5 and 30 seconds, resolving the verified owner each time. After
three failures it drops the batch and waits one minute before another.
Only transport acceptance starts the category's hour. At expiry the sender
automatically mails the pending count, even without another event.
Restart loses pending counts and resets the windows. Delivery can duplicate
if the provider accepts a message but its acknowledgement is lost.
Vault alerts bypass ordinary node and cluster mail budgets. Reserve provider
capacity separately. Each of the four categories has its own recipient
limits (default 30 attempts per day per process).
Before activation, trigger synthetic Denied, AuditFailure, AdmissionLimit
and NetworkChanged events through the real mailer. Have the owner confirm
inbox delivery for each. Record only pass/fail per category and stop on
any failure. Reconcile each trial
operation and unexplained extras against private evidence.

### Shared-user read pilot activation checklist

- [ ] Verify a non-mail alert on `vlpds_vault_alerts_dropped_total > 0`.
  The Ansible stack has Prometheus metrics and vmalert (`ops/alerts.yml`).
  For a supervised singleton drill verify the Worker sends all traffic
  to one named container and the authenticated admin Live metrics page
  shows one reachable node with zero drops. Test the STOP display with a
  synthetic drop before use. Select **Start attended drill** in a separate
  visible window. Keep watching until revocation is confirmed. A positive
  count, missing data, a ten-second gap, a process change, hiding or losing
  the window means stop and close access. Never re-arm mid-window. The
  alarm does not revoke grants. Record pass/fail only. Routine use requires
  independent unattended delivery.

1. Start with one non-public agent's own vault. Before consent verify no
   ordinary Space grant reaches it, including wildcard and first-party
   grants. Stop if this cannot be verified. Get explicit owner approval per
   agent and whole vault, including channels and messages.
   Before activation, issue a synthetic card through the deployed trusted
   proxy. In private issuer storage verify that Session.created_ip matches
   the known client address, not a proxy hop or a spoofed forwarded header.
   Verify a changed source gives one private alert across refresh and read.
   Stop on missing or incorrect attribution. Record pass/fail only.
2. Use one process per card. Keep keys and tokens in memory only. A restart
   generates a new key and requires new approval. Keep the 14-day approval
   maximum and 15-minute access lifetime. Show the following at review and
   consent, and revisit this choice before writes or other people's content.

   > The key is held in my Mac user account, so any agent or compromised program on this Mac could copy it and use it from elsewhere until it is revoked or expires. Other agents on this Mac can use this access. The audit records which client read, not which agent asked.

3. Have the owner drill approval withdrawal and grant revocation separately.
   Within one minute verify issuer rejection of both the previously working
   access and current refresh token, using the original key. Verify no
   delegation or sync credential could be minted and a separate grant still
   works. A revoke 200 alone proves nothing.
4. At least weekly, at each renewal and after every window, reconcile exactly the admitted operations, aggregated
   authenticated denials and the corresponding approval or OAuth revocation
   receipt. A missing session may fail before any audit lookup. Keep the
   issuer denial outcomes separately. A receipt failure alerts without
   blocking revocation. Stop on gaps, unexplained rows or undelivered alerts.

Future phone approval uses the same server entry. Display agent, owner,
vault key, client, thumbprint, actions and expiry. Bind their canonical
digest, a single-use server nonce and a short proof deadline to the proof.
The channel may only narrow permissions. Any change requires a fresh review.

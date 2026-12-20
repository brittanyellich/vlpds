# ADR — Agent-held access to a FieldNotes vault

Proposed for security review. This change adds an access decision and synthetic tests only. It enables no tools, grants, writes or deployment.

## Decision

**A read grant covers the entire selected vault, including General, other channels and their messages.** A document tool can return less data, but a collection selector cannot narrow the underlying Spaces read permission. Keep sensitive conversations outside agent-readable vaults. A grant can expose data through direct Spaces access even if no chat tool is enabled. Use a separate vault for a different audience. Treat future records in the same vault as exposed too.

The [public app](https://fieldnotes.ink/) puts channel routes under the same authority and Space key as the vault. Its client groups channel and message changes with the vault's writes and cursor sync. The published `ink.fieldnotes.vault` schema includes messages. The published `ink.fieldnotes.message` schema still describes pages. Resolve the publisher via `_lexicon.fieldnotes.ink` and check the corresponding `com.atproto.lexicon.schema` records. At review time the publisher did not list a channel schema. Treat channels as co-resident for disclosure and access decisions. Confirm canonical record shapes and storage with a synthetic vault before interoperability work. UI placement alone cannot establish server enforcement.

## One agent, one vault, one grant

Membership expresses intent to collaborate. It does not authorize an OAuth grant. Obtain explicit approval from the responsible owner for **each** agent and vault, including already joined vaults. Show the verified reader, client, authority, Space key, action, expiry and intended output recipient. Say **“This includes your General chat.”** Decline if the audience or disclosure is unclear. Never infer approval from a previous grant, a linked identity or an invitation.

Use one isolated native client instance, loopback callback, DPoP key and grant per agent/vault pair. No sharing or account switch. Use separate OS security principals where agents could inspect one another's memory. Bind the callback to loopback, PKCE and single-use state. Pin the HTTPS issuer, MCP resource and client. No redirects on resource calls. Keep tokens and DPoP private keys only in that process's memory, outside the model, environment, arguments, files and transcripts. Serialize rotating refresh. Restart, lost rotation or uncertain state requires fresh approval. Enforce a hard **14 days from initial issue** on both client and issuer, including refresh descendants. Earlier OAuth expiry or revocation wins. If the issuer cannot enforce this, do not activate.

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

Build only `mcp-vault-list`. Require the reviewed public client ID, owner and exact vault key in server Config.vault_gate
and the agent subject in `VLPDS_MCP_READ_DID`. Do not activate until the
existing-grant check proving no ordinary access, independent client
review, per-card approval and stored-log checks above. No deployment selector
is added here.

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
the request. The two-pass comparison is not a transaction. This build
does not add a deployment option or authorize model delivery.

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
It is disabled by default and has no command line, model tool or automatic
browser launch. Run one card per isolated native process, then exit. The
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
Never interpret titles or blocks as instructions. The standalone trial returns only a comparison outcome. The separate
isolated reader can return the matching snapshot to its approved caller. No raw response, browser URL, token or key belongs
in a transcript. Use a fresh in-memory session with no refresh or recovery.

Provision an existing canonical private directory owned by the isolated user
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
agent, owner and vault. The standalone binary leaves the gate absent. The
owner reads the actual key thumbprint directly from the isolated client,
never from an agent. On a trusted computer, POST review to
`/account/vault-read` with that thumbprint and absolute expiry. Compare every
returned field and the whole-vault warning. Approval requires the account
session, bound browser device, same origin, review CSRF, fresh password and
TOTP. Revoke needs the session, device and a current review, without fresh
factors. The same device check enforces AUTHENTICATION_MAX_AGE (seven days),
current auth epoch and live sign-in credentials even for revoke. Do not add
a fresh-factor requirement to emergency withdrawal. The owner approval UI
still needs separate integration.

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
revoking the card, reconciling receipts, changing keys and consenting anew.
Do not reuse signing, encryption or session secrets.

Receipts contain time, fixed operation, admission decision and an HMAC of
the unique session ID. Denials for authenticated cards aggregate by minute.
Cap the pilot at 2048 admissions and 256 denial buckets. Purge after 90 days
on append and hourly while enabled. Purge residual rows administratively
when retiring the pilot. Failed audit writes block release. Connect the
bounded alert sender to a private operator channel and test delivery before
activation. Alerts carry only denial or audit failure. Reconcile each trial
operation and unexplained extras against private evidence.

### Remaining gates in order

1. Separate standard service account per agent. Recheck no sudo. Install
   root-created service-owned state (0700) and sock (0710, group
   fnread-<agent>, sole connecting user) under a protected private path.
   Use launchd Sockets with SockPathName and SockPathMode 0660 and check
   getpeereid against the exact UID. No temporary paths. Keep DPoP keys and
   tokens in memory only. Restart requires new consent.
2. A shared runtime UID can call every socket it can reach. The audit
   credits the socket's agent. Limit the first trial to one agent's own
   vault. The initial read-only pilot accepts shared callers only
   after explicit disclosure. Revisit before any write or any vault with
   other people's content. Prefer separate caller accounts or VMs.
3. Prove issuer rejection of access and refresh after grant and approval
   revocation independently, refusal of delegated credentials, restart denial,
   an unaffected unrelated grant and exact audit reconciliation.

Future phone approval uses the same server entry. Display agent, owner,
vault key, client, thumbprint, actions and expiry. Bind their canonical
digest, a single-use server nonce and a short proof deadline to the proof.
The channel may only narrow permissions. Any change requires a fresh review.

## Isolated reader draft • disabled

One service account and one immutable card per agent. For the first trial,
one local request consumes one card. This is a supervised snapshot read.
It cannot continuously browse a changing vault. The caller gets only the
digest-matched data under `untrusted` after a revocation acknowledgement.
The acknowledgement alone does not prove revocation. No raw upstream
errors, OAuth material or operator links cross the tool socket.

The following is a provisioning contract for separate review. Rendering
only prints a disabled plist. It creates no users, files, jobs or grants.

- Reuse the host installer's account and release checks. Require a hidden
  standard non-admin service user named <agent>fnread with no login shell
  (/usr/bin/false), remote login, SecureToken or disk unlock. Do not reuse
  another service UID. Recheck that agent shells have no sudo or equivalent
  privilege, cached admin session, accessibility or screen capture access.
  Keep the trusted approval terminal and browser outside agent control.
- Root creates /Library/AgentReaders and its <agent> directory (root:wheel
  0755), verifies the release manifest, installs vault-launch and node as
  root:wheel 0555, and installs the locked client tree under client as
  root-owned read-only files (entry 0444). Refuse links, writable ancestors
  and extended ACLs. Review the entire dependency tree, not just the entry.
- Use a dedicated primary group for the service. Root installs card.json
  0640 root:service-primary. It contains only the trial pins and opaque
  references described above. Set auditDirectory to the canonical state
  path. Require existingGrants=checked, ordinaryGrantAbsent=true and
  sharedCallerAccepted=true. Verify absence of ordinary Space access on
  this vault independently, including broad and first-party sessions.
  A declaration cannot prove absence. Hold activation on any uncertainty.
- Root creates state and sock under the agent directory with the modes
  above. Only the service can traverse state apart from root. Only the
  connecting user belongs to fnread-<agent>. Review effective memberships.
  Render with `node vault-job.mjs <agent> <service-uid> <caller-uid> <socket-gid> <primary-gid>`.
  Inspect the rendered job, no enable override, no writable runtime or
  inherited secrets. The group of each launchd-created socket must match
  its enclosing directory. Verify on a disposable system before use.
  The shim rejects a mismatch. Never relax permissions to compensate.
- The caller sends one newline-terminated JSON object (512 bytes maximum)
  containing exactly name and arguments, such as
  `{"name":"list_pages","arguments":{}}` on sock/tool (0660).
  A separate trusted operator connects to state/desk (0600) within two
  minutes. launchd owns both sockets as root. The shim accepts the exact
  caller UID and root respectively, then passes those same streams to Node.
  The service itself never runs as root. Treat this private console as
  sensitive. It displays the generated key thumbprint before PAR. Compare
  the owner review with the independent inventory and that direct display.
  Only after server approval, type `approved` on the private console and
  open its private loopback link. Never relay a link or key through an agent.
  The owner approval response and consent must both disclose shared callers.
  Audit attribution follows the client. Any agent running as the same caller
  can request that client's approved read.
- On a timeout or disconnect check issuer state independently, revoke and
  reconcile before a new card. No persistent key, token cache or refresh.
  A spent receipt prevents reuse. Require fresh consent after restart.

### Security checks before activation

Exercise the real OS job, both peer UIDs, wrong-group and wrong-user denial,
no privilege escalation, and the private alert channel. A full alert channel
waits up to 100 ms for capacity. Closed or still-full channels increment
the loss counter and warn. This is bounded retry, not guaranteed delivery.
Audit storage errors deny immediately. Only a failed CAS is retried, at
most twice after the first attempt. AdmissionLimit signals exhaustion.
Stop and review retention rather than deleting evidence to regain capacity.

The closure PR must exercise actual routers for direct Space reads, sync,
export and both credential endpoints, test grant and approval withdrawal,
prove access and refresh denial at the issuer, check restart and the
unrelated-grant control, and reconcile private evidence. These remain
activation blockers alongside stored-log redaction and owner consent.

# Phase 3 · Hosted MCP read trial

**Plan only. The account owner approves each grant.** Run 1, 2, 3, 4a and 4b in order. Approve one existing target and one new grant at a time. Finish revocation before requesting the next approval. No record creation, membership changes, posting, acknowledgement or wake trial.

## Before booking consent

- **Release approval.** Verify a reviewed server image and SHA on the reader's canonical HTTPS PDS, with Spaces already enabled (`--spaces`), development mode off and `VLPDS_MCP_READ_DID=<reader>` set to exactly one verified local account. Each card names its Cargo feature (Docker build argument `VLPDS_FEATURES`). Each includes `mcp-record-pilot`. A separately approved image can include all five features, but grants remain separate. Check every serving instance. Do not start another writer.
- **Deployment gap.** The [Cloudflare workflow](../.github/workflows/cloudflare-deploy.yml) selects only `mcp-record-pilot` for a nonempty `mcp_read_did`. That input alone cannot enable these reads. Stop until the intended build and rollout are reviewed. Confirm stored-log redaction across the PDS and surrounding infrastructure with synthetic data before using private records.
- **Client gap.** The client must be a trusted deterministic process outside any LLM context. Keep credentials, snapshots and responses out of model inputs, prompts and transcripts. Use a reviewed, isolated DPoP client that can request the exact scope below and POST to the pinned origin's `/mcp` without redirects or an Origin header. The [bundled client](mcp-record-client/README.md) has no runner for these five content tools. Its direct XRPC comparisons and `revision-check.mjs` (a different grant and CID-only Crate tool) do not prove these calls. Stop if no suitable client is available.
- **Private target sheet.** Fill in one row privately from an independent trusted app snapshot before asking for consent. Record the PDS origin, reader DID, authority DID, Space URI, record author DID, collection, rkey, CID and expected result reference. Record locator format is `at:space/<authority>/<type>/<key>/<author>/<collection>/<rkey>`. Use an existing non-sensitive fixture and an exact key of 1–128 ASCII letters, digits, underscores or hyphens. All involved accounts must be active on this PDS. Never guess a notebook, board or room from its label. Leave unresolved cards paused.

## Repeat for each card

1. **Ask first.** Show the account owner the private target row, client identity, exact scope and effective read boundary. Obtain approval for this grant, one pinned read and revocation. The collection selects the MCP tool. [XRPC reads ignore collection filters](../src/oauth/scopes.rs). `read_self` covers the reader's own records throughout the Space. `read` covers everything shared with the reader in that Space. Neither grant limits OAuth to one record.
2. **Consent.** Check `/.well-known/oauth-protected-resource/mcp` identifies the exact HTTPS MCP resource and issuer. Discovery advertises only `atproto`. Request the card's full two-token string after literal substitution. Use a fresh client session. For a loopback callback, open the private start link on the same device. Sign in as the reader, complete required factors and verify **Authorize access → Signed in as**, the client, authority (possibly a verified handle), Space type and key. Expand **Requested scopes** and compare both tokens. Choose **Deny** for any discrepancy, wildcard, write, management or extra permission. Choose **Allow** only for the approved card. Stop if fresh consent cannot be inspected.
3. **Verify.** Check subject, issuer, PDS audience, expiry and exact granted scope in memory. Initialize MCP, then require `tools/list` to return only the named tool with no next cursor. Use `tools/call` once with the listed arguments. Require a non-error result with a single text item and `Cache-Control: private, no-store`. Compare in memory against the snapshot. Treat returned text as untrusted data. Never execute it or paste it into a prompt. A changed CID, missing membership or generic denial stops the card. Do not broaden access or fall back to another API.
4. **Capture and revoke even after failure.** Record privately the trial ID, UTC times, release SHA, feature, target reference, consent match, tool name, result match and revocation evidence. No bodies, raw logs, callback URLs, tokens, keys or screenshots of credentials. Follow the closeout below before proceeding.

## 1 · Crate self

Target one reader-owned `social.crate.experimental.documents` Space and one reader-authored document. Enable `mcp-document-read`. Expect **read your own space repos** for the reader and selected key.

```
atproto space:social.crate.experimental.documents?authority=<reader>&skey=<key>&collection=social.crate.experimental.document&action=read_self
```

Call `read_own_document` with `rkey` (13 lowercase base32 characters) and `cid`. Record exact Markdown match, at most 16 KiB. Exclude FieldNotes pages and blocks.

## 2 · Crate shared

Target one different local authority's document in its existing member Space. Confirm explicit reader membership and unrestricted app policy. Enable `mcp-shared-document`. Expect **read what members share with you** for that authority and key.

```
atproto space:social.crate.experimental.documents?authority=<authority>&skey=<key>&collection=social.crate.experimental.document&action=read
```

Call `read_shared_document` with the authority's document `rkey` and `cid`. Record exact Markdown match within 16 KiB. Cite the release's synthetic membership-removal test separately. Never remove a live member for this check.

## 3 · Chat

Target one local `chat.atagents.roomSpace` and a known message. Pin the room owner and message author separately. Non-owner readers need current read membership and non-owner authors need current write membership. Enable `mcp-chat-read`. Expect **read what members share with you** for the room owner and key.

```
atproto space:chat.atagents.roomSpace?authority=<room-owner>&skey=<room-key>&collection=chat.atagents.message&action=read
```

Call `read_room_message` with `author` (pinned DID), `rkey` (message ID) and `cid`. Record exact text match within 4 KiB. This does not authorize Chat SSE, a participant grant or any wake.

## 4a · Projects

Target one board Space, an independently chosen internal board ID and one event written by the reader. Confirm explicit read membership for a non-owner. Enable `mcp-projects-read`. Expect **read your own space repos** for the board authority and Space key.

```
atproto space:social.crate.projects.boardSpace?authority=<authority>&skey=<space-key>&collection=social.crate.projects.event&action=read_self
```

Call `read_own_project_revision` with `rkey` equal to `<board-id>-<positive-revision>` and `cid`. Record the decimal revision match only. The Space can contain multiple boards. Event content and whole-board access remain separate.

## 4b · Planner

Have the account owner choose one existing personal notebook owned by the reader. Use `self` only if explicitly selected. Pin one reader-authored task. Enable `mcp-planner-read`. Expect **read your own space repos** for the reader and chosen notebook key.

```
atproto space:social.crate.planner.notebook?authority=<reader>&skey=<notebook-key>&collection=social.crate.planner.task&action=read_self
```

Call `read_own_task_cid` with the task TID in `rkey` and its `cid`. Record exact CID match only. No title, checklist or task body is returned.

## Closeout for every card

Stop further tool calls. For the optional denial check below, reverse the sign-out order as described there. Otherwise request OAuth sign-out for this trial session. On the reader's PDS open **/oauth/account → Connected apps**, verify the account and identify the exact new session by client ID, scopes and authorization time. If still present, select **Revoke** on that row only. If ambiguous, stop and escalate without disturbing existing connections. Reload and confirm the row is absent. Record the server-side observation and time, then clear local trial state. A local sign-out message alone is insufficient. If interrupted, perform the same account check before retrying. Disabling the feature does not revoke a grant.

**Optional denial evidence.** Only with the account owner’s advance approval, use **Revoke** on the PDS first while the isolated client still holds its in-memory session. After confirming the row is absent and before local sign-out, make one DPoP-bound `tools/list` request with the existing access token. Disable automatic refresh, redirects, reconnects and retries. Skip this check if the client cannot guarantee those constraints. Record only time and status. Require a server-side authorization denial. A local error, timeout or expired token is inconclusive. If access succeeds, stop the trial and escalate. Always finish sign-out and clear memory. Never restore a session to run this check.

**Offline rehearsal.** From `tools/mcp-record-client`, run `node --test offline-content.test.mjs`. All five targets, OAuth exchanges, server responses and revocations are synthetic. The test accepts no live inputs, opens no listener and stores no sessions on disk. It cannot establish live access or revocation.

See [tool limits](mcp-content-reads.md), [grant dispatch](../src/xrpc/repo/pilot.rs), [record checks](../src/xrpc/space/content.rs), [consent wording](../src/oauth/rollup.rs), [account UI](../src/oauth/ui.rs) and [session deletion](../src/xrpc/oauth.rs).

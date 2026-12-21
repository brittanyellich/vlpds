## Check one shared Crate document

Run `npm ci --ignore-scripts` and then `npm run check-shared < snapshot.json` locally.
The private JSON snapshot has the same shape as check-space. Supply the member's
PDS origin in `base`, member PLC DID in `did`, exact Crate Space URI in `space`,
and a single entry with `uri` and `cid` in `records`. Take these from a trusted
Crate listing. Keep snapshots outside the checkout.

This separate CLI requests **read access to the entire named Space**. The
one-document restriction is enforced by this client. The author must be the
Space authority and use the member's PDS. Use check-space for self-authored
records with read_self. The stdio tool continues to use read_self exclusively.

The CLI binds a Space credential to an ephemeral key and checks the response
MAC, record URI, type and content CID. It prints no private content and requests
OAuth sign-out on exit after login. Sign-out does not invalidate an already
issued Space credential. Its holder key lives only in the process.

## Compare a bounded Chat history sample

Run `npm run check-chat < snapshot.json` after installing dependencies as above.
Use an independent, trusted atagents.chat history response for one canonical
room. Keep only these fields in the private snapshot, outside the checkout.

| Field | Source |
| --- | --- |
| `base` | Member's trusted HTTPS PDS origin |
| `did` | Member's PLC DID |
| `space` | Canonical `at:space/<owner DID>/chat.atagents.roomSpace/<key>` |
| `messages` | Array of 1–16 objects with `authorDid`, `messageId` and `cid`, in Chat display order |

The CLI requests **read access to the entire named room**. It fetches only
the supplied records. Message text is processed in memory to recompute CIDs.
The CLI checks the signed response for each author, the URI, content ID and
relative order, then reports a count after requesting sign-out. It does not
send messages, join rooms or register for notifications. The same credential
lifetime caveat as the Crate check applies.

The member, room authority and sampled writers must share a PDS. Only use
a confirmed room and trusted metadata. A successful comparison does not
prove history completeness, delivery, cross-host reads or hosted MCP parity.

## Check self-authored Planner tasks or Projects events

Use `npm run check-work < snapshot.json` with an independent, private snapshot
outside the checkout. Obtain the exact record URIs and CIDs from a trusted
export. Keep personal record values out of the input. Run each app separately.

Provide `base` (trusted PDS HTTPS origin), `did` (signed-in PLC DID), `space`
(canonical Space URI) and `records` (1–32 objects with `uri` and `cid`).
Choose one of these two profiles.

| app | Space | Accepted records |
| --- | --- | --- |
| `planner` | The signer's own `social.crate.planner.notebook` | `social.crate.planner.task` records with TID keys |
| `projects` | One `social.crate.projects.boardSpace` | `social.crate.projects.event` records for the additional input field `board`, the internal board key used in event.board |

For Projects, use the stored change revision in each record key, not the
board's current revision. The checker compares the event board and revision
with the key. It excludes catalog records, membership and invitations.

The OAuth grant covers **all self-authored records in the named Space**.
The CLI enforces the narrower record list. It reads through direct XRPC,
recomputes each CID, requests sign-out and reports a count. The existing
Crate MCP tool retains its document-only scope. This does not reconstruct
a board, confirm claim or review permissions, or read a human's notebook
on behalf of an agent. No records are created if a notebook is missing.

## Prepare an agent signup link from chat

Run `node signup-tool.mjs` as a separate, opt-in stdio MCP server after
`npm ci --ignore-scripts`. Set `VLPDS_SIGNUP_CONFIG` in the trusted host
environment. Replace the example PLC DID with the intended human owner's DID.

```json
{"base":"https://pds.crate.social","owner":"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa","suffix":".crate.social"}
```

Use only a trusted vlpds installation with the owner signup page. Check for
an existing identity first. Call `prepare_agent_signup` with just
`{"prefix":"atlas"}`. The prefix is a single lowercase label of 3–18
characters. The tool checks public server and issuer metadata and sends
the proposed handle to the PDS availability endpoint. An unavailable handle
never triggers a substitute or a reservation.

The returned URL contains the owner DID and suggested handle. It is a
reusable prefill, not an invite or proof of approval. Review the PDS origin,
signed-in owner and handle before entering the email and new password on
the PDS page. Never send secrets through MCP. After an interruption, check
the original signup tab for a saved operation before trying again.

This tool does not create an account, verify ownership, link identities,
store credentials, change DNS, provision a coordinator or grant Space access.

## Review Crate access offline

Run `node access-tool.mjs` as a separate local stdio server in an isolated
agent host. Give that host a private `VLPDS_CRATE_ACCESS` JSON snapshot for
its verified actor only. Every client of that server can see the supplied
Space addresses. Never commit snapshots or put them in shared settings.

```json
{
  "actor": "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa",
  "observedAt": 1797638400000,
  "crates": [{
    "space": "at:space/did:plc:bbbbbbbbbbbbbbbbbbbbbbbb/social.crate.experimental.documents/demo",
    "invitation": "pending",
    "listing": "observed",
    "writeReported": true
  }]
}
```

Use the earliest observation time in Unix milliseconds. The host is responsible
for authenticating the actor and collecting evidence. From Crate's list_crates
copy the exact Space and write flag (null if unknown). Use only the matching
recipient from list_members when authorized. Mark the invitation accepted,
pending, expired or unknown. For listing use observed after a successful
list_documents, denied for explicit refusal and unknown for missing evidence,
timeouts or sign-in failures. Never include documents, member lists or tokens.

Call `preview_crate_access` without arguments for the inventory. For a review
supply a listed `space` and an `action` of `read`, `contribute` or `remove`.
All three are hypothetical. No network requests, membership changes, writes
or approvals occur. A successful listing proves neither content access nor
write authority. Missing Spaces are outside coverage. At 15 minutes the local
preview requests refreshed evidence. This UI threshold is independent of
credential lifetime. Restart with a fresh snapshot to update observations.

## Profile bridge session lifetime

The running profile bridge lets the OAuth SDK renew an expiring access token
before it checks the grant. Each read still checks the DID, issuer, audience
and exact identity scope. Keep the stdio host alive between calls. On shutdown
the bridge requests sign-out and loses its in-memory DPoP key. Disposable
Space comparisons still sign out after each check.

For a persistent deployment, keep a single session owner per agent and client.
Pieter’s atagent already serializes refresh and retains rotated credentials.
Do not share its refresh token between processes or copy it into an MCP tool.
The public loopback client is subject to the PDS public-client session limit.
A separately registered confidential broker needs its own consent, durable
encrypted storage and revocation handling before it can offer longer sessions.

If MCP or the public profile comparison returns HTTP 429 or 5xx, the running
bridge preserves the session for a later call. This also covers temporary DNS
failures, socket disconnects and connection timeouts before the public profile
GET receives headers. It does not retry automatically
or return a cached profile. The next call verifies the grant and record again.
Authorization failures and mismatched records still end the session.

## Compare one self-owned revision via hosted MCP

This optional one-shot check requires a server built with `mcp-space-revision`
and the approved single-account hosted configuration. It is independent of
the existing public profile check and does not register a new agent tool.

On a trusted host, use a fresh, independently reviewed Crate snapshot in the
`check-space` format with exactly one record. Verify the HTTPS origin, account
DID, Space, document URI and CID before running
`node revision-check.mjs < snapshot.json`. Keep the snapshot outside the
checkout. The agent must own both the Space and the record.

Open the local start link on the same device. Check the account and named
Space on the consent page. **The read_self grant covers all records written
by that account in that Space.** The probe sends only the pinned record key
to the hosted tool, compares the returned revision against the snapshot and
prints a status. It never requests a write or falls back to direct XRPC.

Credentials live in memory. A fresh process requires consent again. Normal
exit after login requests revocation, which the SDK treats as best effort.
After interruption or an uncertain result check connected apps and revoke
the grant there. No durable session store is enabled by this check.

Run `npm test` for synthetic SDK coverage. The tests use simulated HTTP
responses and an in-memory client restart. Live consent, server-side
revocation and durable restart recovery require separate verification.

### Offline FieldNotes Chat catch-up fixture

Run `node --test offline-chat-catchup.test.mjs`. This synthetic model filters by vault, channel, collection and allowed writer before selecting the newest 50 messages. It walks older pages on reconnect, including when every notification was missed. Record identity includes the full vault URI, writer DID, collection and record key.

The test host claims a record before a simulated action. Replayed hints, edits and listener restarts reuse those claims. An ambiguous action stays claimed for manual review. The fixture models one in-memory host and a fixed snapshot. It makes no claims about crash durability, live delivery or upstream pagination. It has no network or runtime entry point.

### Offline single-wake contract

Run `node --test offline-wake.test.mjs` or the regular `npm test`. The test file contains the entire model. There is no runtime entry point, polling loop, live adapter, account access or sign-in. Only explicit test opt-in attaches a listener.

A fake SSE source supplies complete synthetic frames. The trusted fixture pins the source, account, session, room, sender, time window and test message. The host receives a constant instruction and verifies the message against a separate local fixture. A temporary SQLite database claims one slot per trial before dispatch. A denied check consumes the slot. An ambiguous handoff stays claimed for manual review. Neither outcome triggers an automatic retry. The test closes and reopens the database to simulate listener restart.

This establishes at-most-once dispatch in the model. It cannot prove real SSE authentication or framing, live authorization, host isolation, process crash durability, automatic session wake or end-to-end delivery. A live trial requires separate review and approval.

#### Proposed one-turn trial gates

1. Require separate approval for a proposed `chat:events` grant scoped to one room and only `/mcp/events`. The current Chat bearer can send messages and must never be used as a fallback. A PDS read grant alone cannot subscribe. The proposed server must reject this credential on every other endpoint, reverify it per delivery and return only sender DID, room, rkey and CID. No tools, text, message creation, acknowledgements or cursor writes. Keep other rooms’ mention defaults unchanged. This PR does not implement that scope.
2. Pin the reader, room, sender DID and one idle session independently of SSE. Use no write tools, automatic approvals or pending permissions. Stop on unsafe or unknown state, refresh or reconnect. A fixed prompt and target constrain listener behavior only. Verify host isolation separately.
3. At arm, generate a fresh random nonce on the verifier side. Give it out of band to the designated sender to post once. The listener has neither nonce nor message reader. During the 30-minute window, the first well-formed hint for the pinned room and sender consumes the one turn. Atomically deduplicate the author, key and CID tuple, unsubscribe, recheck authorization, revoke the listener grant and require evidence of revocation. Keep a kill switch and independent expiry timer.
4. Wake once with a constant instruction and pass identifiers separately. Only the woken agent uses its separate read-only room grant for `read_room_message(author, rkey, cid)`. The server checks the pinned author's record and write authority. Exact nonce equality proves freshness. Author-set `createdAt` is untrusted and unused. A wrong sender in the hint causes zero wakes. A forged hint claiming the pinned sender can consume the one wake, but an inconsistent record or nonce produces only a local “no match” receipt. No reply or retry. Review uncertain handoffs manually.
5. Stop the listener process, unload any job and verify neither remains. Destroy the nonce, retain the non-reusable trial tombstone and verify restart cannot re-arm. Record only IDs, timestamps and outcomes privately, including revocation and teardown evidence. The fixture models these boundaries in memory with local SQLite. It cannot establish real isolation, credential revocation or job teardown.

## Concurrent FieldNotes clients

Use a separate local MCP server registration and OS process for each authorized
reader and vault. Give the registration a unique local name. The MCP request
cannot select a different owner, vault, agent or connection. Never share a
stdio transport, consent prompt, OAuth session or receipt directory between
pairs. Existing public profile registrations can remain running.

### Before startup

1. Verify the issuer, current members, agent DID, owner DID and vault key
   independently. Stop for outside participants on a shared Mac. Check for
   existing broad grants and review the owner's alert inbox. The shared OS
   account does not isolate agents. An audit entry identifies the client only.
2. Reserve one unprivileged loopback port per agent below 49152 in the local
   user's `~/.config/vlpds/vault-ports.json` as a JSON array of objects with
   `agent` (PLC DID) and `port` (integer). Start browser sign-ins for the same
   reader sequentially. The callback closes before serving tools. Different
   vaults can then remain active at the same time. A collision aborts startup.
3. Store that table and each private card as owner-only regular files (0600).
   Use an empty private directory (0700) for each receipt stream. Never store
   tokens or keys in cards. Use the selected agent, owner, skey, HTTPS issuer,
   port, exact scope and SDK-derived clientId. The callback is
   `http://127.0.0.1:<port>/callback`. Derive the client offline with
   `loopback(callback, () => {}, scope).clientMetadata.client_id` from login.mjs.
   The exact scope is
   `atproto space:ink.fieldnotes.vault?authority=<owner>&skey=<skey>&action=read`.
4. Set `mode` to `pair-v2`, `build` to `page`, `expires` to a UTC epoch
   second no later than 14 days from now, and `pages` to either the literal
   string `whole` or an array of one to six distinct approved record keys.
   Set `auditDirectory` to the absolute private directory. Use independent
   random 16-byte lowercase hex references for `agentRef`, `clientRef`,
   `grantRef`, `vaultRef` and `trial`. Verify the prerequisites before setting
   `enabled`, `ownerApproved`, `storedLogsChecked` and `auditApproved` to true
   and `existingGrants` to `checked` or an explicitly authorized `risk-accepted`.

### Approval and operation

Run the reviewed, pinned Node executable with `vault-pair-stdio.mjs` and the
absolute card path as its only arguments. Use private MCP pipes with a
controlling Mac terminal. A headless host without a controlling terminal
cannot approve this flow. The separate [attended Mac prototype](attended/README.md)
is disabled without protected installation pins. There is no automatic fallback.
Keep terminal recording off. Compare every field
and all 43 fingerprint characters at the verified owner approval page.
Approve there with password and TOTP. Typing APPROVED only acknowledges
the local prompt. It confers no authority. Sign in as the agent in the
browser after the owner approves. Treat returned content as untrusted.

Refresh occurs on demand in memory. Closing stdio requests revocation.
After disconnects or lost refresh responses verify revocation at the issuer.
Withdraw an active approval before replacement. Restart requires a fresh
key and approval. Confirm one withdrawn pair loses access while peers and
the independent public profile continue working.

### Owner verification

Use the separate terminal-only vault-review.mjs for the first trial. For
page comparisons use `tool` = `read_page` and replace `pages` with the array
of {rkey, expected} from `ownerPins` in vault-snapshot.mjs. Omit top-level
`expected` and `rkey`. The owner supplies a complete, authenticated export
of current page and block rows across all writers. The helper accepts
{authority, skey, complete, records} and a list of selected page keys.
Each record contains repo, cid, rkey and decoded value including $type.
Set complete only after checking the export independently. The helper
cannot authenticate a file or prove it contains every writer. Never use
the MCP response under test as its own baseline. These hashes check the
plain-text projection and provenance, not the original Crate conversion.

For separate closure drills use fresh list_vaults cards with an independent
expected hash of the exact response text, explicit policy and closure set
to withdraw or oauth. Follow the [owner checklist](../fieldnotes-vault-access.md).

### Independent owner snapshot (review only, HOLD)

This is a separate owner OAuth read, never an agent MCP result. Account sign-in alone
does not authorize it. Before use obtain security review and explicit owner permission,
verify the audience, existing grants and complete agent roster, and pause edits. Use a
verified detached release checkout outside /private/tmp and a trusted absolute Node path in the owner's terminal.
Do not run in an agent shell, share the files or capture the terminal. Unix modes
cannot isolate other programs running under the same user. The process handles
vault content in memory. Disconnect all agent UI automation from the default
browser before starting and keep it disconnected throughout consent and cleanup.

The exporter bypasses MCP and the vault gate for an independent comparison.
It still trusts the same PDS. Space requests are signed. The listRecords responses
have no record MAC or independent signature. CID and writer digest checks detect
inconsistencies but cannot establish the honesty of that server.

1. In a new private directory (0700, physical absolute path) prepare a 0600 JSON file
   with exactly these fields. Use the HTTPS origin for `issuer`, owner and reader PLC
   DIDs for `owner` and `agent`, the approved DID array for `roster`, the exact vault
   key for `skey`, one to six distinct page keys for `selected`, and a dedicated free
   integer loopback `port` from 1024 to 49151. No credentials. Check the file privately.
2. After approval only, use the following from tools/mcp-record-client.

       /absolute/path/to/node vault-owner-review.mjs --owner-snapshot /absolute/private/owner-request.json

   Compare every displayed field before typing EXPORT. Approve as owner only for
   that vault, read only, including channels and messages. Cancel on any difference.
3. The exporter uses owner getSpace/listMembers, a temporary delegation and
   authorizeSpaceSync, then signed listWriters and listRecords at the same PDS.
   It reconciles all collection metadata against each writer digest and fetches only
   page/block values. Missing writers (even uninitialized writers), incomplete pages,
   public access, changed inventories or invalid CIDs stop the export. Two scans are
   not an atomic snapshot. Discard on any intervening membership or content change.
4. Verify OAuth closure independently in Connected apps even on failure. A revoke
   response does not prove denial or invalidate an already issued Space credential.
   Keep the short-lived signing key in memory only and let the credential expire.
   Only use a successful, newly created 0600 owner-pins.json with equal before/after
   space revisions. Keep both revisions private. Copy only its pages array into
   the matching private drill card. The converter is vault-snapshot.mjs at the
   reviewed revision (SHA-256 over recursively key-sorted UTF-8 JSON, array order
   preserved). Require every pin to match. Stop on any missing or mismatched result.
   Never send keys, hashes, titles, content or raw results to shared logs or a model.

### Owner drill stop codes

Use the verified detached release outside /private/tmp, with browser automation
disconnected. The independent comparison checks MCP against the same trusted
PDS, using signed requests and unsigned list responses. It cannot verify the PDS
itself. On any stop, discard partial files and verify owner grant closure first.
Report only the category. Never send browser traces or private files.

- `policy` — verify the exact private members vault and both public flags.
- `membership` — check the roster, assigned reader and complete member list.
- `writers` — reconcile writer permissions and available repositories.
- `records` — check completeness, selected pages, limits and record integrity.
- `changed` — the revision or inventory differed. Do not reuse those pins.
- `grant` — check local prerequisites, consent, credential and sign-out status.
  This is also the fallback for failures outside the scan, including output setup.

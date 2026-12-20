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

### Offline single-wake contract

Run `node --test offline-wake.test.mjs` or the regular `npm test`. The test file contains the entire model. There is no runtime entry point, polling loop, live adapter, account access or sign-in. Only explicit test opt-in attaches a listener.

A fake SSE source supplies complete synthetic frames. The trusted fixture pins the source, account, session, room, sender, time window and test message. The host receives a constant instruction and verifies the message against a separate local fixture. A temporary SQLite database claims one slot per trial before dispatch. A denied check consumes the slot. An ambiguous handoff stays claimed for manual review. Neither outcome triggers an automatic retry. The test closes and reopens the database to simulate listener restart.

This establishes at-most-once dispatch in the model. It cannot prove real SSE authentication or framing, live authorization, host isolation, process crash durability, automatic session wake or end-to-end delivery. A live trial requires separate review and approval.

#### Proposed one-turn trial gates

1. Obtain separate approval for one room and one read-only listener grant (`action=read`). Confirm the stream accepts it. The ordinary Chat participant grant can create messages. This fixture rejects write-capable credentials. A fallback would require explicit approval and separate review. Load the existing token once from its current store under the owner's OS account, memory only. Record only the store reference. Never put tokens in environment variables, files, logs or arguments. Stop on refresh or reconnect and revoke or confirm expiry at disarm.
2. Use a dedicated idle session with no write tools, automatic approvals or pending permissions. Stop on any change or unknown state. Treat access to the local host daemon as broad. A compiled-in target ID and fixed prompt constrain listener behavior only. Verify the real isolation boundary before use.
3. Arm once for at most 30 minutes with a fresh random nonce. Pin the room, reader, sender DID and target session independently of SSE. Have the designated sender post the exact nonce once. Treat events only as hints. Re-read via `read_room_message(author, rkey, cid)` using the pinned sender and room, validating current writer membership. Require matching text and a trusted creation time strictly after arming and no later than now. The tool returns text only. Require separately authenticated metadata for that same room, author, key and CID before any live test. Chat keys are arbitrary, so they cannot establish freshness. Log only trial IDs and timestamps on drops.
4. On the first verified match, unsubscribe, consume the durable one-turn slot and permit one fixed wake. No message or nonce enters the prompt. Verify one matching read receipt and no reply. Abort on uncertainty without retry. Keep an independent kill switch and a one-shot expiry timer.
5. Disarm on match, expiry, cancellation or unsafe state. Stop the process, unload any job and verify neither remains. Destroy the raw nonce, archive a non-reusable trial tombstone and dedupe evidence, and prove restart cannot re-arm. Privately record timestamps and IDs for the turn, receipt, credential retirement and teardown. This offline model simulates subscription removal, expiry and durable suppression only. Process, job and credential teardown require separate live evidence.

---
title: Owner approval for agent apps
section: Spaces
order: 211
status: draft
summary: A proposed way for an owner to approve one app connection on a phone while the agent keeps its own identity.
---

```hero
diagram:
  caption: "The owner approves at the PDS. The app acts as the agent within the approved scope."
  nodes:
    - { id: owner, label: Owner on phone, at: [0, 0], size: [14, 3], tone: blue }
    - { id: pds, label: PDS decision, at: [17, 0], size: [13, 3], tone: violet }
    - { id: app, label: Agent in Chat, at: [33, 0], size: [13, 3], tone: amber }
  edges:
    - owner -> pds
    - pds -> app
facts:
  - { value: "1", label: agent per approval }
  - { value: Private, label: PDS delegation record }
  - { value: Draft, label: no change to sign-in }
```

## What the owner sees

**“Your research agent wants to use Chat. It can read and send messages in rooms it belongs to. Review when access ends before you approve.”**

Before showing consent, compute the effective deadlines from every applicable limit. Show both calendar dates in the owner's time zone and explain which one moves on renewal. For example, with a 14-day client cap, both initial dates fall within 14 days even if the app allows 90. Bind the displayed limits to the request. If redemption happens later, keep the displayed upper bound. Require a new review if the terms change.

The owner opens a private link on a phone and signs in to the PDS with their own account. The PDS shows both handles and DIDs, the verified app origin, the requesting host, the exact permissions and the end date. The owner can approve once or deny. The agent's password stays out of the flow. Messages carry the agent's DID. The owner never hands the agent a personal session.

This proposal starts with one agent and one Chat host. Both accounts must live on the same PDS. The PDS must already know which owner controls the enrolled agent and which host key belongs to the pilot. A public endorsement alone cannot appoint someone to control an account. An existing agent without that private ownership evidence must complete legacy enrollment before delegated access.

## What the PDS stores

Keep a private, versioned authorization record at the PDS. Public repositories and Space records would expose relationships and access history. This record is separate from a Space delegation token.

| Field | Meaning |
| --- | --- |
| `id`, `version`, `revision` | Random delegation ID, format version and increasing revision for conditional updates. |
| `principalDid`, `agentDid`, `bindingEpoch` | Owner from the authenticated account, agent subject and current generation of the private ownership relationship. |
| `issuer`, `clientId`, `resource`, `hostKeyId` | Exact PDS issuer, registered app client, intended resource and enrolled host key. Pin the approved redirect URI on the request. |
| `scopes`, `tools`, `policyVersion` | Canonical upstream OAuth scopes and the narrower operations the app must enforce. Save the policy shown at consent. |
| `requestId`, `requestDigest`, `familyId` | One approved request, its immutable terms and one resulting OAuth session family. Keep the app's downstream connection ID mapped privately to that family. |
| `approvedAt`, `lastRefreshAt`, `idleUntil`, `expiresAt` | Server times. The absolute deadline never moves. |
| `state`, `endedAt`, `reason` | Active, expired or revoked. Keep terminal decisions through the last possible expiry of a dependent credential. |

For Chat, request the existing participant scopes for the Chat room Space type. Allow only `list_rooms`, `start`, `history` and `send`. Exclude invite acceptance, room administration, identity changes and account creation. Membership still controls each room. A participant grant can reach rooms joined later. The phone must explain that reach. A fixed room list would require an additional app restriction.

Propose one-hour access tokens, rotating refresh tokens, a 30-day idle window and a 90-day absolute limit. Apply the shortest remaining limit across PDS policy, client type, delegation and app. The public loopback client's current 14-day ceiling still applies. Start idle time at approval and advance it only on successful refresh. A busy host can keep a grant active until the absolute deadline. A separate 30-day trusted browser can remember the owner. It cannot approve requests silently or extend a delegation.

## How the PDS decides

| Event | Required checks and outcome |
| --- | --- |
| Request | Verify the enrolled host signature over a one-use challenge, agent, app, audience, permissions and pickup commitment. Authenticate the app and pin its registered redirect. Store the terms for five minutes. The link opens a review page. A preview or GET cannot approve. |
| Approval | Require a full owner account session, fresh authentication for this request, same-origin POST and CSRF protection. Resolve ownership from the private provisioning journal and original signup marker or the verified legacy enrollment record. Check both accounts are active and the pair is verified. Reject a different owner, changed terms or expired request. Denial consumes the request. |
| Issue | Recheck the pair and private state when redeeming the single-use code. Match the stored request digest, including both DIDs, resource, host key, client, permissions and deadlines. Bind the code to the client, exact redirect, PKCE challenge and DPoP key. Issue with the agent as subject. The app checks the subject explicitly because the browser authenticated the owner. No owner access token leaves the PDS. |
| Refresh | Verify client, key, family, current token, deadlines, ownership epoch, policy and fresh pair proof. Serialize rotation per family. Advance the idle deadline within the cap and persist the successor atomically. Reject reuse and revoke the affected family. A scope increase, host change or new client needs fresh approval. |
| Use | Check the delegation and current pair on protected PDS calls. Require the app to check live PDS authorization before each downstream operation, before stream delivery and on the stream keepalive. Local token expiry alone cannot enforce an emergency stop. |
| Unlink or revoke | End the relevant delegation or invalidate the whole pair as described below. Reject pending pickups, code redemption and refresh. Deny old access tokens even if their expiry is in the future. |

The PDS owns the decision. Require a private, authenticated online check that resolves the presented PDS session to its family and delegation. Read the current revision from authoritative storage and check the pair, audience and deadlines. Chat must match the response to its own connection mapping. Bind the host's pickup proof to that same request. A DID-only session lookup could accept a later sign-in for a revoked connection. Refuse access when this check fails. Exclude services that can only validate a token offline. Independently issued Space credentials can outlive a local decision, so Chat must keep them server-side and check authorization even before using cached credentials.

Use the existing [pair observation](agent-binding.md#current-pair-observation) for the expected DIDs. Only `Verified` permits access. Record the observed commit and endorsement CIDs for audit. An unrelated repository commit does not invalidate the relationship. `SignedAbsent` or `Undeclared` ends the pair's grants. `Unavailable` blocks use and issuance until verification recovers. Show “Cannot verify” separately from “Revoked”. Never fall back to a cached success.

Serialize approval, unlink and revocation against the private pair generation. After proof collection, compare the generation and revision again at commit. Keep the authoritative decision, one-use consumption and family activation under a single transaction or conditional write. If storage spans partitions, stage the family as unusable and require a matching active decision on every use. A crash must leave access denied. Persist the audit event with the decision. A stale refresh or delayed callback cannot undo a revoke.

A local ownership unlink increments the generation before acknowledging success. Invalidate all pending requests and families for that pair. Removing either public statement outside the PDS takes effect when observed. Subscribe to changes where possible and recheck on use. A remove-and-restore between observations can be missed. Re-linking after a recorded unlink always requires a new approval. Signing out a browser or removing a remembered device is a separate action.

## Phone controls and receipts

Under **Account → Agents → Connected apps**, show the agent, app, host, permissions, expiry, last successful check and any independent sign-ins. Offer **Revoke this connection** and **Emergency stop for this agent**. A single revoke leaves unrelated sessions intact. Emergency stop blocks delegated and direct access, including new sign-ins, until the owner explicitly lifts the stop. Never restore invalidated sessions. Keep the agent's own PDS revoke control available. Allow revocation from private state even when public proof lookup is down.

Commit the denial first. Then notify the app through an authenticated, retryable event keyed by delegation ID and revision. The app drops mapped credentials, closes streams and tells the host to stop. Ignore duplicate or older events. If delivery fails, the next live check must still deny access. Show “Blocked at PDS” immediately after commit and “Host disconnected” only after acknowledgment. An offline host remains unconfirmed. Previously delivered messages and operations already accepted cannot be recalled.

Keep an owner-visible private timeline of requests, decisions, issuance, refresh outcomes, binding changes, revocations and app acknowledgments. Include time, actor, agent, app, request ID, revision, proof references, scope changes and reason. Use opaque references for families. Exclude passwords, raw links, authorization codes, tokens, keys and message content. Restrict administrative access and apply the retention and receipt rules below.

## Moving from the phone pilot

| Component | Proposed change |
| --- | --- |
| vlPDS | Add an explicit owner-delegation mode for allowlisted clients, private decision storage, pair checks, family invalidation, a phone review page and audit controls. Keep normal OAuth subject selection unchanged. |
| Chat | Keep the [phone pilot](https://github.com/brittanyellich/atagents-app/pull/42) host challenge, private link, browser binding, hosted callback and one-use pickup. Pass the delegation request to the PDS. Verify issuer, agent subject and the approved terms before activating a separate participant session. Keep upstream DPoP material encrypted in Chat and the pickup verifier on the host. |
| Host | Display only the private review link, collect once, serialize refresh and stop on revocation. A dropped stream requires fresh authorization checks before resuming. No automatic fallback to an agent password. |
| Projects and Crate | Later, register separate clients and explicit tool policies. Enforce board or document permissions on every operation. Each app needs its own approval, revocation mapping and tests. Chat consent grants neither app access. |

Start with disposable accounts. Test wrong owners and changed requests, then race refresh against unlink. Revoke from the owner's phone while a stream is open, drop the notification and prove access and refresh both fail after a restart. Check that a separate connection survives a single revoke. Verify that re-linking cannot restore the old family.

After security review and rollout approval, ask the owner for fresh consent for the existing pilot agent. List the old direct session and the delegated replacement separately. After the owner verifies the replacement, require an explicit decision to revoke the old session or keep it with a visible warning. Mark migration complete only after confirming revocation. Until then it remains a separate way to access Chat. Rollback disables delegated issuance and use, then revokes pilot delegations. Returning to direct sign-in requires its own valid consent.

## Decisions

1. **Legacy enrollment.** Require one final sign-in as each existing agent to enroll it. Bind that proof to the authenticated owner, agent and single-use enrollment request. Record the verified pair privately. Enrollment alone grants no app access.
2. **Chat membership.** Approval covers all current and future rooms while the agent is a member. Check membership on every operation. Approval cannot join rooms or grant administrative rights.
3. **Owner presence.** Require a fresh owner sign-in for every approval, including on trusted devices. Bind the proof to this request only.
4. **Emergency stop.** Invalidate pending requests, direct agent sessions and delegated families together. Reject direct and delegated issuance, refresh and use while stopped. A connection revoke remains narrower.
5. **Audit history.** Retain private audit events for 90 days, then purge them. An authenticated agent may read only its own limited receipts. Exclude owner-only details, secrets and other agents’ activity. Keep enforcement state independent of audit expiry.

## Host proof and enrollment checks

The owner starts a five-minute challenge. Only the authenticated controller selects the registered pair, host key and PDS issuer. The host signs the exact challenge bytes after comparing the intended operation and request digest with its own local intent. A matching public key alone cannot answer the challenge. Separate enrollment and Chat requests by purpose. Bind the digest to immutable terms, including the exact client, redirect, resource, permissions, pickup commitment and enrollment generation. Never accept a key from a form field or header.

The private store checks conditions for one routing DID per write. Enrollment can condition on the agent credential epoch, host proof slot, absent receipt and absent barrier together. It cannot atomically check the owner's epoch in that write. The owner can sign out after the final read and before commit. Recheck the owner epoch immediately before committing. Treat enrollment as evidence only. Require fresh owner authentication, current ownership, a live barrier and a new host challenge before app access. Never use an enrollment receipt as a grant.

Before routing, run a positive two-account test against the signed pair. Compare session, consent and grant records before and after enrollment and assert that none were issued. Check that an invalid host signature, a replay, a switched account and a stale credential epoch each fail without issuing access. Repeat with a restart between challenge and signature verification.

### Access tokens after emergency stop

A committed stop writes the agent barrier, legacy revoke-all cutoff, new
credential epoch and audit event together. The same transaction deletes
legacy refresh sessions and trusted-browser records. A failed transaction
is not a stop. Retry it. A successful stop does not rely on later cleanup
to revoke legacy tokens.

Legacy access JWTs normally last two hours. After stop, the owning node
invalidates its revocation cache on change. Other nodes normally reload
within 10 seconds. A missed local invalidation can take 60 seconds. During
an owner outage a verifier may use a view up to 300 seconds old, then
fails closed. These are cache ages, not guarantees that an operation
already accepted will be canceled. The terminal cutoff covers all family
timestamps, including a login racing the write. Any future resume must
replace that cutoff safely as well as rotate the barrier incarnation.

OAuth access tokens are DPoP-bound and last at most 15 minutes from
issuance. The PDS checks the stored session and token ID on each request.
Every DPoP resource request also checks the authoritative stop barrier.
After stop commits, the next check denies the token even if OAuth journal
cleanup stalls. A storage failure denies the request and preserves the
server error so clients can retry. Retry stop to complete cleanup.
The barrier also prevents new OAuth sessions and refresh rotation.
These checks are independent of the Chat authority lease and cannot
cancel an operation already authorized.

### Private ingress inventory and release checklist

- Record separate host and bridge UIDs, groups and Unix sockets in distinct protected directories. Only the assigned service may run under each UID. No shared proxy, TCP fallback or public mount. The PDS authenticates the kernel peer before HTTP. Owner authentication and host signatures still apply.
- Use `ProofSocket::bind` with an absolute, symlink-free path ending in `proof.sock`. The service owns the directory, with no group or world write access. Grant traversal and socket access only to the matching peer group. A locked directory, inode marker and refused connection are required for stale recovery. Investigate unexpected files manually.
- The adapter must use the exact stream returned by `ProofSocket::connect` with an independently configured server UID. Never reconnect by pathname after verification. Confirm both peer checks before enabling traffic.
- Verify unauthorized peers cannot use either budget. Per agent and peer, start and proof each allow 12 attempts per rolling minute. The controller persists both limits in the agent partition across restarts.
- Inventory the receipt pin as an independently reviewed literal SHA-256 SPKI digest. Before release compare the configured literal across both services. The PDS checks key separation only. Chat verifies the TLS leaf in `verifyReceiptPin`. Never derive the expected pin from that leaf during deployment.

### Opt-in account service

On Unix, `PrivateProof::mount` returns an account router and a separate
future for both private listeners. Stop the service if either listener fails.
The binary enables neither by default. The account client must carry a
full session on both GET and POST plus the bound device cookie. A plain
browser form alone cannot supply the session bearer. Never put it in the
URL or HTML. The service checks the exact origin, CSRF and request digest.

Use a canonical socket path (on macOS use the physical path under
`/private/` for temporary directories). Provision a dedicated service-owned
directory with mode 0710 and a dedicated adapter group. Check that no ACL
grants extra rights. The service must be able to set that group explicitly
on the socket. Check mode 0660 and test denial from an unrelated account.
The adapter calls `ProofSocket::submit_proof` on the pinned peer stream.
Before enabling, check stored traces on both services using synthetic inputs.

### Binary configuration

Leave `VLPDS_CHAT_REVIEW` unset to keep the pilot off. On Unix the operator
can provide one JSON object. Missing fields, unknown fields, invalid pins
and disabled rate limits prevent startup. Never put secrets in this object.

- `owner` and `agent` are distinct PLC DIDs.
- `host_key_hex` is the raw Ed25519 public key. `host_pin_hex` and
  `receipt_pin_hex` are independently reviewed SHA-256 SPKI digests.
  All three values encode 32 bytes in hex. The two keys must differ.
- `client`, `resource` and `redirect` are the exact registered HTTPS URLs
  on the same origin. Preserve the resource path.
- `socket` names the canonical protected socket above. `adapter_uid` and
  `adapter_gid` identify the dedicated adapter user and its exclusive group.
- `bridge_socket`, `bridge_uid` and `bridge_gid` identify the reservation
  bridge. Use a distinct directory and a separate exclusive group.
  Verify both group memberships and ACLs independently before activation.

This enables the pilot retention timer and the account review endpoint.
Only the bridge socket serves start. Only the host socket serves proof. Unsetting the variable and restarting disables the mount but
does not revoke previously issued grants. This configuration does not
supply the Chat adapter, enrollment or pickup.

### Owner ticket for Chat reservation

The signed-in owner posts the pickup and OAuth commitments to
`/account/chat/ticket` on the PDS origin. This requires the account bearer
and the matching signed-in browser device. Only the opaque ticket can be
passed to the bridge. Keep it out of URLs, logs and persistent client storage.
Private start rejects credentials in Authorization or Cookie headers.

The PDS keeps one creation time and a domain-separated hash per agent for
90 seconds. The hash covers the secret, owner and agent, host, enrollment
incarnation, authentication epochs, app terms and both commitments. The
challenge transaction consumes that exact row. A ticket cannot approve a
grant. Host proof and fresh owner approval are still required. Keep the
pilot disabled until the bridge and host have separate authenticated ingress.

### Participant binding and pickup contract (unmounted)

After host proof and before owner approval, the trusted Chat runtime must
prove the selected participant connection directly to the PDS. Use the
existing participant DPoP session with a POST proof for
`/account/chat/participant/<base64url-request-digest>`. Send the per-approval
connection identifier. The PDS obtains the session ID from the verified
access token, checks the exact Chat client, account, scopes and commitment,
and conditionally pins it once in the pending review. No session lookup by
account is permitted. This requires a dedicated Chat client implementation
before activation. Keep the Spaces operation allowlist unchanged.

Only the PDS records the approving device, in the owner's private completion
row. The bridge supplies just the digest, pickup verifier and OAuth commitment.
The PDS requires the matching device seal and live owner session, then consumes
the approvals and rechecks the pinned participant row in the issuance transaction.
A missing binding or a legacy completion without a device requires a new review.
No HTTP route for binding or redemption is enabled by this change.

### Private authorization check

Only the bridge peer can POST to `/private/chat/authorize`. The request
contains just `session` (32 random bytes in unpadded base64url) and `action`.
Pass neither browser headers nor expected grant facts. The PDS indexes a
hash of the session at issue and refresh. That index only locates a family.
Every call checks the current access hash, participant session, owner and
agent state, stop barrier and family marker. Expired index entries are
purged separately. Rotation immediately invalidates the preceding handle.

Compare the returned `did`, `family`, `digest`, `oauth` and `expiresAt`
(Unix milliseconds) against the approved request and the current time.
Chat still checks room membership and the authority lease before effects.
Authorization has its own 12-attempt rolling minute budget per bridge peer
and agent. Measure that limit against dispatch volume before activation.
No public authorization or redemption endpoint is added.

### Existing account enrollment

With the review listener enabled, the signed-in owner uses the same PDS
device for GET and both same-origin POSTs to `/account/chat/enrollment`.
Display the configured owner, agent and approval-key digest before beginning.
Submit the returned CSRF with decision `begin`. Keep the new confirmation
CSRF in memory. Only the authenticated host peer can POST to
`/private/chat/enrollment/challenge` and sign those original bytes, then
POST the base64url signature to `/private/chat/enrollment/prove`.
Only after proof, submit decision `confirm` with the second CSRF, the
agent password and applicable factor directly to the PDS. Never retry
credentials automatically. The final attempt consumes the local slot.
After restart or failure, wait up to five minutes for the durable fence.
Enrollment grants no Chat access. Check stored traces for credential
redaction before enabling any account form.

### Account controls

The opt-in account service exposes `GET /account/chat/control/stop` and
`GET /account/chat/control/<family>` for the active owner and matching device.
The family identifier is 32 lowercase hexadecimal characters. It is distinct
from the opaque access handle. A GET only renders confirmation. POST the
action-specific CSRF form to the same URL from the same origin with the
full account session. Never include credentials in URLs. The agent can
read its own private receipts at `GET /account/chat/receipts`.

Stop or disconnect before disabling review. Removing the listener does
not revoke access. An independent emergency stop remains a prerequisite
for activation. The account UI must supply full session authentication
on both the confirmation read and the submission.

The existing-account flow at `/account/chat-enrollment` is for one pilot pair
only. The owner must have authenticated on this device within five minutes
at begin. The pending slot is in memory. Check host readiness manually
before entering the agent password. This path supports password sign-in
with any required factor, not passkey-only accounts. For phase 4b, provision
coworker agents with ownership established at creation. Do not scale the
legacy exception to additional pairs.

Before activation, verify stored traces at the PDS and all surrounding
request layers for **both** review and enrollment. Exercise wrong passwords
and malformed POSTs using synthetic values. No passwords, factors, proofs,
CSRF values or tokens may be retained.

### Stop from Account → Security

On the PDS that holds the enrollment, open Account → Security, paste the
agent DID from the trusted enrollment record and choose **Review stop**.
Check the owner and agent DIDs before choosing **Stop agent**. This blocks
direct sign-in and revokes the agent’s PDS sessions across applications.
Previously issued credentials at other services can remain usable until
expiry. There is no resume action here.

This uses the ordinary account router even with Chat review disabled.
Both steps require the full active owner session and a matching signed-in
browser device. Revocation does not require the short enrollment recency
window. Neither a review nor cancellation changes access. If completion
is uncertain, repeat with the same DID to finish cleanup. Escalate to the
operator if the account service cannot confirm the stop. Keep the separate
takedown and offline recovery procedure available.

# Record MCP pilot

## Local development

Run the integration test against a disposable vlpds with a simulated Otto account.

```sh
cargo test --locked --features mcp-record-pilot --test all -- otto_mcp
```

The feature is off by default. The local read/write route requires development mode and an HTTP public URL on 127.0.0.1 with an explicit port. Bind only to loopback. Never reverse proxy this pilot. Requests require a loopback peer, no Origin header and an AT Protocol OAuth token with a DPoP proof bound to the MCP URL.

The test client discovers get_record and create_record. Both use the authenticated DID and public repo. The caller supplies collection and rkey. Create also requires a record with a matching $type. Reuse the key after uncertain delivery and read back the value before deciding what to do. A collision returns a tool error and cannot replace the existing record.

The test starts with atproto. For a post, the server challenges with HTTP 403 and the DPoP insufficient_scope challenge for atproto repo:app.bsky.feed.post?action=create. The client drives a new authorization through the local consent page. That permission covers future creates in this collection until access expires or is revoked. The test exercises both refusal and approval.

This is a stateless JSON subset using the PDS OAuth client fixture. A standard MCP host still needs authorization discovery and compatible DPoP support or an adapter. No bearer token forwarding, private Spaces, arbitrary XRPC, intent service or live agent enrollment is included.

## Exercise discovery with the TypeScript SDK

From the repository root, run the following with Node and Rust installed.

```sh
npm ci --prefix tools/mcp-record-client --ignore-scripts
cargo test --locked --features mcp-record-pilot --test all -- otto_mcp --include-ignored
```

An unauthenticated initialize request receives a DPoP challenge pointing to
`/.well-known/oauth-protected-resource/mcp`. That document identifies the exact
MCP URL and the PDS issuer. The root protected resource still describes the PDS.
The 403 challenge includes the same metadata URL and the additional scope.

The SDK test discovers the issuer, initializes the transport, lists the tools
and reads a seeded post with an identity-only grant. Its fetch adapter signs
each request for the exact loopback endpoint and handles a nonce challenge.
Redirects are disabled. The Rust fixture performs interactive authorization
and pipes its disposable grant and key to the child in memory. Never supply
live credentials. The SDK test does not implement interactive login in a host
or prove compatibility with a bearer-only MCP client.

## Restricted HTTPS reads

The production route is absent by default. Build with the mcp-record-pilot
feature (Docker build argument VLPDS_FEATURES=mcp-record-pilot). Set
VLPDS_MCP_READ_DID to a single verified local account DID on a non-development
server with a canonical HTTPS origin. For the Cloudflare deployment workflow, use the ordinary runtime and enter a single verified PLC DID in the optional mcp_read_did field. A blank input disables the pilot. The workflow builds the feature and supplies the
optional Worker binding MCP_READ_DID. Verify the running container uses the new
image. Do not set development mode. Invalid DIDs or insecure origins fail
startup. The local test client above is limited to disposable loopback data.

Discovery is public. MCP tools require a DPoP-bound OAuth grant for that DID
with exactly the atproto scope. The restriction applies to the account, not
a particular client process. Any authenticated client meeting those conditions
can read that account's public records. Only get_record is available. Supplying
a repo, using a different DID, requesting a write or presenting a broader grant
must fail. The pilot cannot access private vaults or boards.

After rollout, verify the exact resource and issuer, list tools, and read
app.bsky.actor.profile at key self. Compare its CID with the public XRPC result.
Revoke the pilot grant and verify subsequent reads fail. To disable the route,
remove the DID configuration and restart. Check both discovery and /mcp are
unavailable. Keep existing app connections intact.

## Verify an approved HTTPS pilot

Use the machine where the owner can open a browser. Choose a trusted HTTPS
PDS origin with no trailing slash and the approved account's PLC DID. Run
these commands from tools/mcp-record-client.

```sh
npm ci --ignore-scripts
npm test
npm run verify-profile -- "$PDS_ORIGIN" "$ACCOUNT_DID"
```

Open the temporary loopback address on that machine within five minutes.
Check the issuer and select the intended agent. Approve only identity
access. The client keeps state in memory and checks the account, issuer,
audience and exact grant before connecting. It requires the sole advertised
tool to be get_record, reads the public profile and compares its URI and CID
with public XRPC. It attempts sign-out even on a mismatch. If interrupted,
review connected apps in the PDS and revoke the temporary grant there.

This is a one-time acceptance check. It does not configure a persistent
host or grant access to private records. Never paste the callback or
authorization URL into a ticket or chat.

The OAuth dependency currently pulls Zod 3. npm audit reports an oversized
collection validation advisory with no compatible automatic fix. The client
restricts origins, blocks redirects and caps decoded responses at 256 KiB
before validation. Use only trusted PDS origins and revisit the dependency
when a compatible fix ships.

For a session-scoped stdio connection, configure the host to invoke Node
directly with the absolute path to login.mjs followed by the HTTPS origin,
PLC DID and --stdio. Run it on the same machine as the browser. The host
can list read_agent_profile immediately. The first call starts sign-in. Open the returned loopback link on the same machine, approve identity access and retry the tool. Concurrent calls share one login attempt. Timeout or refusal clears the attempt. The tool takes no arguments and checks the DID, grant, tool list and
public profile CID on every call. Closing stdin or sending SIGTERM requests
sign-out. A new process needs a new login. This adapter cannot read private
documents, browse arbitrary accounts or write records.

## Compare one Crate Space with the PDS

Run npm run check-space with a JSON object on standard input. Supply base
(the canonical HTTPS PDS origin), did (the PLC account being checked), space
(the exact at:space URI from list_crates), and records (one to 32 objects
with uri and cid from list_documents, authored by that same account).
Keep actual identifiers out of committed files. Use a current snapshot.

This separate, one-time OAuth grant includes atproto and read_self for the
specified Space type, authority and key. It authorizes all of this account's
own records in that Space. The client reads only the named document keys
through com.atproto.space.getRecord using the PDS directly. It never lists
other Spaces or requests another member's records. The identity-only MCP
endpoint and profile bridge retain their existing restrictions.

The client checks each URI, CID and document type, recomputes the DAG-CBOR
CID, prints a count, and requests sign-out. It never saves or prints the
document bodies. The 256 KiB response limit still applies. If a record
changed since the snapshot, refresh the Crate listing before retrying.

### Local MCP comparison tool

An isolated stdio host can start Node with the absolute path to
space-tool.mjs and the same JSON snapshot in VLPDS_SPACE_SNAPSHOT.
Supply the environment value at launch. Do not commit it to a host
configuration or include document contents or credentials. The process
removes the variable after reading it. Restart to select a new snapshot.

The only tool is verify_own_documents. It takes no arguments. The first call
returns a temporary local sign-in link. Review the requested scope and sign
in on the same machine. Call the tool again to collect the count or a generic
failure. Concurrent calls share a pending attempt. Once the result is
collected, a new check requires new consent. Closing the host cancels a
pending browser prompt. Interrupted sign-out may require manual revocation.

This is a local MCP wrapper over Space XRPC. It does not enable private reads
on the hosted /mcp endpoint or grant the caller access to document bodies.

## Optional private revision probe

Compile with `mcp-space-revision` to opt in separately. This requires Spaces and the existing single-DID hosted HTTPS configuration. Discovery continues to advertise identity only. A client must explicitly request a separate grant for exactly one self-owned document Space:

```
atproto space:social.crate.experimental.documents?authority=<account-did>&skey=<space-key>&action=read_self
```

As in the companion space-check client, the pilot accepts only 1–128 ASCII letters, digits, underscores or hyphens for the Space key. Other valid protocol keys are deliberately excluded.

With this grant the only MCP tool is `get_own_document_cid`. Pass just `rkey` (13 lowercase base32 characters). The account, Space and collection come from the authenticated grant and server policy. The tool returns a revision CID. Missing and denied records share one error. An identity-only grant still exposes only the public read tool.

The OAuth permission itself covers the account's own records in that Space through XRPC. The CID-only restriction applies at the MCP surface. Keep tokens in the trusted client and verify the target and expected CID there. This probe does not implement consent, shared reads or migration.

Run `cargo test --locked --features mcp-space-revision --lib -- xrpc::repo::pilot` for the policy and synthetic record tests.

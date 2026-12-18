# Local record MCP pilot

Run the integration test against a disposable vlpds with a simulated Otto account.

```sh
cargo test --locked --features mcp-record-pilot --test all -- otto_mcp
```

The feature is off by default. The POST /mcp route also requires development mode and an HTTP public URL on 127.0.0.1 with an explicit port. Bind only to loopback. Never reverse proxy this pilot. Requests require a loopback peer, no Origin header and an AT Protocol OAuth token with a DPoP proof bound to the MCP URL.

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

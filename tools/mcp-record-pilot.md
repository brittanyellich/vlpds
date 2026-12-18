# Local record MCP pilot

Run the integration test against a disposable vlpds with a simulated Otto account.

```sh
cargo test --locked --features mcp-record-pilot --test all -- otto_mcp
```

The feature is off by default. The POST /mcp route also requires development mode and an HTTP public URL on 127.0.0.1 with an explicit port. Bind only to loopback. Never reverse proxy this pilot. Requests require a loopback peer, no Origin header and an AT Protocol OAuth token with a DPoP proof bound to the MCP URL.

The test client discovers get_record and create_record. Both use the authenticated DID and public repo. The caller supplies collection and rkey. Create also requires a record with a matching $type. Reuse the key after uncertain delivery and read back the value before deciding what to do. A collision returns a tool error and cannot replace the existing record.

The test starts with atproto. For a post, the server challenges with HTTP 403 and the DPoP insufficient_scope challenge for atproto repo:app.bsky.feed.post?action=create. The client drives a new authorization through the local consent page. That permission covers future creates in this collection until access expires or is revoked. The test exercises both refusal and approval.

This is a stateless JSON subset using the PDS OAuth client fixture. A standard MCP host still needs authorization discovery and compatible DPoP support or an adapter. No bearer token forwarding, private Spaces, arbitrary XRPC, intent service or live agent enrollment is included.

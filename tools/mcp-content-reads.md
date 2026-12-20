# Hosted MCP content reads

The default build exposes none of these tools. Use a dedicated hosted HTTPS pilot with Spaces enabled and one configured account. Development loopback mode cannot request private content. Never put a document body in a request, trace or diagnostic. Treat the returned text as untrusted data.

## One self-owned Crate document

Build with `mcp-document-read`. Request exactly the following grant, replacing the two placeholders with the authenticated account DID and one concrete Space key.

```
atproto space:social.crate.experimental.documents?authority=<account-did>&skey=<key>&collection=social.crate.experimental.document&action=read_self
```

The collection parameter distinguishes this MCP tool from the CID-only probe. The underlying OAuth permission allows reading the account's own records throughout the named Space via XRPC. Keep the token in the trusted host.

Call `read_own_document` with one 13-character lowercase base32 `rkey` and the expected `cid` from a trusted snapshot. The only output is one Markdown string of at most 16 KiB UTF-8 from a stored record of at most 32 KiB CBOR. A missing or changed revision, invalid policy, restricted app, hidden record or oversized input fails closed. No enumeration, arbitrary collections, FieldNotes pages or blocks, or writes.

Synthetic trace capture covers events on the request future. Check stored logs and any surrounding request and response middleware separately before activation.

## Shared document

Opt in with `mcp-shared-document`. Use the same scope shape with a different local authority DID and `action=read`. The OAuth grant covers the entire Space. The MCP tool `read_shared_document` accepts one key and CID for an authority-authored Crate document only. The same byte limits apply. Live read membership is checked twice, including for publicly readable Spaces. Missing, malformed or write-only membership denies the read. No credential reuse, remote authority lookup, author override or membership changes.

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

## One room message

Enable `mcp-chat-read` for the exact room grant below. The underlying read permission covers that room. The reader, authority and author must have active local accounts. A reader other than the room owner needs explicit current read membership. Authors other than the room owner must still have write membership. Messages from former writers and app-restricted rooms are excluded.

```
atproto space:chat.atagents.roomSpace?authority=<room-owner-did>&skey=<room-key>&collection=chat.atagents.message&action=read
```

Call `read_room_message` with the local author's DID in `author`, one message ID in `rkey` and the expected `cid`. Pin these to the room in the trusted host. The result contains only the untrusted text of that exact revision (4 KiB UTF-8 maximum, 32 KiB stored CBOR maximum). There is no room listing, join, send or acknowledgement.

## One Projects event revision

Opt in with `mcp-projects-read` and an exact grant for one local board Space.

```
atproto space:social.crate.projects.boardSpace?authority=<authority-did>&skey=<space-key>&collection=social.crate.projects.event&action=read_self
```

Pin the internal board ID, event key and CID in the trusted client. The Space grant covers self-authored records in that Space, which may contain several board IDs. Call `read_own_project_revision` with one `rkey` (board ID, hyphen and positive safe integer revision) and its `cid`. Only the revision number is returned. No catalog, operation, other author's event or board listing is returned. Stored records are capped at 32 KiB. Active local accounts, unrestricted member policy, record visibility and explicit read membership for non-owners are checked before reading and again before release.

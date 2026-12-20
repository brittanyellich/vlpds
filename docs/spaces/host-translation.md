---
title: Private host translation
section: Spaces
order: 212
status: draft
summary: Translate authenticated host proof requests to fixed private socket operations.
---

```hero
diagram:
  caption: "The adapter checks the client certificate and verifies the PDS socket peer before passing a proof."
  nodes:
    - { id: host, label: Host client, at: [0, 0], size: [14, 3], tone: blue }
    - { id: adapter, label: Adapter, at: [17, 0], size: [13, 3], tone: violet }
    - { id: pds, label: PDS socket, at: [33, 0], size: [13, 3], tone: amber }
  edges:
    - host -> adapter
    - adapter -> pds
facts:
  - { value: "1", label: request per connection }
  - { value: "3", label: fixed operations }
  - { value: "204", label: proof success }
```

## Host identity

Use the dedicated host adapter identity only. Never use a reservation
bridge identity, an owner session or a public account listener. Supply
the private service certificate and key, client trust anchor, independently
reviewed SHA-256 pin of the agent host's client certificate DER and
canonical socket settings to `HostTranslator::new`. Only the agent host
holds the mTLS client credential. Neither Chat nor the bridge may hold
it. The agent host separately pins the server SPKI.
The embedding supervisor must bound concurrent connections and alert
on persistent listener errors. Pass each accepted TCP stream to
`serve_one` once. This library opens no listener by default.

## Request handling

Only the three fixed POSTs under `/v1/chat/` are supported. The translator
opens the verified host socket and uses that exact stream. No browser
credentials, redirects, arbitrary paths, retry or connection pooling.
For `enrollment/challenge` return the original UTF-8 bytes as a JSON
string. For `enrollment/prove` and `prove`, only a PDS 204 means verified.
The latter also returns the submitted digest. A lost response requires a
new review. Neither side releases a reservation.

Before activation verify the service identity, dedicated socket group,
both TLS pins and expiry, private listener reachability, stored log
redaction and the complete client-to-PDS exchange with disposable accounts.

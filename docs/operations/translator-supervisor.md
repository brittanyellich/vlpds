---
title: Host translator supervisor
section: Operations
order: 240
status: draft
summary: Configure an isolated TLS adapter for host proofs.
---

```hero
diagram:
  caption: "The supervisor authenticates the host before forwarding a single request to the verified socket."
  nodes:
    - { id: client, label: Agent host, at: [0, 0], size: [14, 3], tone: blue }
    - { id: adapter, label: Supervisor, at: [17, 0], size: [13, 3], tone: violet }
    - { id: socket, label: PDS socket, at: [33, 0], size: [13, 3], tone: amber }
  edges:
    - client -> adapter
    - adapter -> socket
facts:
  - { value: "4", label: concurrent streams }
  - { value: "1", label: request per stream }
  - { value: "7 days", label: rotation warning }
```

## Before activation

Run the separate `vlpds-host-translator` binary only as the dedicated host
adapter account. The PDS and reservation bridge run separately. Install a
reviewed executable and service definition controlled by the operator.
Do not give agents permission to modify them. Starting the PDS alone
does not start this listener.

Record the private address, dedicated group membership, canonical PDS
socket path, both peer identities, reviewed pins and rotation date in
the private inventory. Restrict incoming traffic to the host client.
Use an RFC 1918 or IPv6 unique-local address with a fixed nonzero port.
Do not publish it through a proxy. Confirm the socket group contains
only the adapter. Use canonical paths, including `/private` on macOS.

## Files

Under the root-owned `/Library/AgentTranslator` directory install
`inventory.json` as root, mode 0444. It contains no secrets. Supply
integer fields `host_uid`, `pds_uid`, `socket_gid` and `rotate_at` (UTC Unix
seconds), plus strings `listen` (address and port) and `socket` (absolute
path ending in proof.sock). Both real and effective process identities must match the configured
host adapter account. Reject shared or inherited ACLs during provisioning. On macOS the supervisor also checks for extended ACLs at startup.

The adapter owns the 0700 credentials directory below that root. Its
single-link regular files have mode 0400. Use a directly issued server
leaf in server.der, matching private key in server-key.der, dedicated
client trust anchor in client-ca.der and exactly 64 hex digits without
a newline in host-client.sha256. The latter is the independently reviewed
SHA-256 of the agent host client certificate DER. Only the agent host
holds the client private key. Neither Chat nor the bridge receives it.
The host separately pins the server public key.

Set rotation before the earliest expiry, including the remote client
certificate. The supervisor can inspect only the local leaf and CA at
startup. Check the client expiry independently. Restart with reviewed
replacements before the deadline.

## Supervision

Forward fixed stderr alerts and unexpected exits directly to the operator.
Only a full minute without an accept error resets the failure count.
After six exponential delays, the supervisor closes the listener and
waits one minute before rebinding. It allows two such restarts per process.
A third persistent failure or failed bind exits. Leave automatic process
restart off and require operator review before restarting.
Check alert delivery before enabling traffic. A seven-day rotation warning
and a hard stop at the deadline supplement external expiry monitoring.
Each stream gets one request and at most four streams run at once.

## Stored-trace gate

Before activation, exercise a valid synthetic proof, an invalid client
certificate and a malformed request on the isolated test deployment.
Use distinct synthetic markers in the request body and test certificate.
Check the **stored** supervisor, service manager and surrounding request
logs for that exact time window. Confirm a known fixed alert arrived so
an empty query cannot pass the check. Require no marker, body, credential,
certificate or proof bytes. Keep evidence in the private inventory.
Repeat after changes to logging or transport. Never use live credentials.

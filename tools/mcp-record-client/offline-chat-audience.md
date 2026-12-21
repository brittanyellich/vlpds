# Channel audience and exact-message fixture

Run `node --test offline-chat-audience.test.mjs` in this directory. The fixture
has no live adapter, token, listener or MCP registration.

- Provision separate vaults for different audiences. Everyone with vault read
  access can read its channels, including General. Hiding a channel changes
  visibility in the client, not the vault grant.
- Resolve the sender from the authenticated writer repository. A hint is
  untrusted. Pin the full vault URI, writer DID, collection and record key.
  Require the expected CID for that exact revision, then check the channel.
- Recheck membership, expected audience, effective channel visibility and
  record identity immediately before release. Changed or unavailable state
  gives a fixed refusal. The fixture uses one generation to model removal
  followed by rejoining.
- The directory and repository are synthetic trusted inputs. A real reader
  must authenticate the repository, resolve channel versions and tombstones,
  and obtain a complete membership snapshot. CID equality alone proves none
  of those things. The final check cannot retract data already delivered.

These checks model a conservative agent policy, including current write
membership for the sender. They do not alter human history or authorize reads.

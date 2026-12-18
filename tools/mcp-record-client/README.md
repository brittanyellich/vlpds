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

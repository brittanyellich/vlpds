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

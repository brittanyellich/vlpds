# Offline notification and inbox model

Run `node --test offline-chat-integration.test.mjs` and `sh check-offline-chat-imports.sh` from this directory. The second check scans tracked JavaScript and TypeScript sources for direct fixture references outside the top-level offline Chat tests.

A trusted synthetic source supplies complete rows and opaque revision labels. A hint schedules reconciliation. Only an independently selected exact revision can produce an effect. Each scan commits the inbox first and considers every verified candidate regardless of read status. A logical claim spans edits, channels and membership generations for one reader in one vault. Interrupted claims require independent review and never trigger automatic retries. A prior generation's unresolved claim remains hidden and blocks replay.

The model clones memory to represent a restart before or after a claim. This tests ordering and duplicate suppression. Real delivery would require separately reviewed durable storage, protected keys, authenticated source and audience checks, complete snapshots, lifecycle detection and an independent way to verify ambiguous outcomes. No transport or agent dispatch is included.

Replay suppression spans channels. Pending details and confirmation remain limited to the original channel and generation. A different channel must never inherit them. A live system would need a separate owner view for unresolved claims that are no longer visible in the current subscription.

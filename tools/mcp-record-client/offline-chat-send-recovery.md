# Recovering an uncertain Chat send

Run `node --test offline-chat-send-recovery.test.mjs` in this directory. The model has no network, login, persistent storage or wake path.

1. A deliberate new send gets a new operation ID. Bind it to the authenticated writer, full vault URI, channel, audience generation and exact text. Preserve the original message key and creation time. Identical text can be intentional.
2. Claim the attempt before sending. Check current private audience, writer and channel at the create boundary. Never overwrite a collision.
3. After a lost response, resolve the original vault, writer, collection and key. Verify the exact record CID and recheck permission before confirming. A missing, replaced or inaccessible record stays unresolved. Do not silently allocate another key or send again.
4. If the audience changed, stop. A message committed before revocation may already be visible. A suppressed confirmation cannot undo delivery. Resolve uncertainty privately before authorizing any new send.

Maps model an atomic journal and immutable record snapshots across client reconstruction. Two fixed keys and a fixed clock are fixture data. A real transport would need durable protected intent storage, atomic claim and create-only semantics, authoritative membership generations and independent writer verification. Record equality establishes the desired state, not which process committed it. An interruption after claim can leave an unsent message requiring human review. Never put the body or operation context in diagnostics.

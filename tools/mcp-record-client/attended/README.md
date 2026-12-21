# Owner-attended Mac launcher — offline prototype

**Disabled.** There are no installation pins. Native mode fails before opening the card. Do not install, configure, authenticate or use against a vault. Live use requires a PR, separate Roast and security reviews of the native code, owner approval for installation, and an attended acceptance test. Any signing identity or purchase needs separate owner approval.

## Launch and trust

- The existing terminal mode opens and checks a controlling terminal before reading private files. A detached host gets a refusal even with APPROVED on stdin. It never falls through to another mode.
- Only the explicit `--native` argument selects the prototype. It accepts just one pair and one to six pinned page keys. The existing pair validation, assignment table, grant checks and authorization sequence stay in force. The owner alone decides any content matches.
- A future reviewed installation must protect the entire detached release tree, dependencies, Node, launcher and helper against same-user writes. The owner performs the administrative installation. Run as the unprivileged owner. The pin set belongs inside the protected release and includes the absolute Node and launcher paths and SHA-256 hashes, the fixed helper path and exact CDHash. A reviewed ad-hoc signature can be pinned. The launcher checks paths, ancestors, ownership, effective writability and the signature before spawning. Only the root-owned installation protects against tampered imports. Runtime checks detect installation errors. They cannot establish trust in the bootstrap that performs them. The administrator must verify and protect the entire tree independently.
- Before loading the SDK and pair code, the native bootstrap walks the pinned release root, including hidden files and all of `node_modules`. The same checks repeat before helper launch. It rejects non-root ownership, group or other write bits, effective write access including ACLs, symbolic links, multiply linked files and special files. A future release must use a dedicated directory with the expected `tools/mcp-record-client` layout and real files only, including dependency executables. Standard package-manager links in `.bin` will fail this check.
- The host process ancestry is diagnostic only. A valid parent chain cannot prove human presence. The helper observes parent death. The launcher aborts on host EOF or shutdown. Pending MCP input stays separate from the helper and is bounded. There is no shared listener, broker, approval file or terminal emulation.
- The helper requires no Accessibility or Automation permission. Agent hosts must lack both during owner steps. Only the owner manages those settings. Protect the screen and disable recording. Do not share the owner confirmation surface with an agent.

## One local confirmation

The existing bind callback produces the exact public display from the validated card and the fresh key thumbprint before PAR. It includes the owner and reader DIDs, vault key, client ID, page policy and keys, expiry, full grouped JKT, approval origin and shared-Mac risk. No MCP argument supplies those fields. The helper gets no card, bearer, refresh token, private key, browser URL or credential. Its absolute executable receives no arguments, an empty environment, and only private input/output pipes with stderr ignored.

Each direction uses one big-endian 32-bit length followed by canonical UTF-8 JSON and EOF. The request has a random 32-byte hex nonce and the exact display text (16 KiB maximum, 32 KiB encoded envelope). The helper must render the whole text in a key, frontmost window on an unlocked console. Compare every field with the trusted owner approval page. The owner must approve there with password and TOTP. A click and typing APPROVED are friction, not evidence of a human. A fresh LocalAuthentication context uses device-owner authentication with zero biometric reuse and is invalidated after use. The accepted device-owner policy allows Touch ID, the Mac password and, on supported systems, Apple Watch. Do not switch to biometrics-only without a new owner decision, since that would remove password fallback. No cached decision is requested.

The helper checks the visible bytes again and returns at most 256 JSON bytes containing decision, digest and nonce. The launcher independently hashes its own exact display bytes. Only one byte-exact matching reply followed by EOF and successful process exit is accepted. Cancellation, timeout, lock, loss of foreground at confirmation, parent death, truncation, altered fields, malformed or duplicate output and failed checks all stop the flow. The prompt has at most 120 seconds within a 300-second launch window, capped by the card expiry. One attempt per process, no retry on cancellation or refresh. The reader's exclusive loopback port prevents simultaneous binds for that reader. A new attempt requires a new launch and nonce. There is no cross-launch rate database.

**OS authentication is local acknowledgement only.** PDS owner password and TOTP approval remain the authorization. Agent OAuth remains separate. Only after confirmation may the client proceed to PAR, browser sign-in and MCP. After approval a same-UID agent may still read process memory, keys or tokens and use the session. Consent protection does not isolate that session.

## Offline evidence and limitations

From the MCP client directory, run `node --test vault-attended.test.mjs` and `npm test`. The synthetic SDK fixture intercepts requests and uses a local test port. The detached refusal and piped-child tests use no owner card. The only simulated responders live in tests.

On macOS, type-check the release sources with `swiftc -typecheck attended/Policy.swift attended/main.swift`. Compile the independent policy test from `attended/Policy.swift` and `attended/tests/main.swift` only. It exercises framing, exact bytes, authentication failure, truncation, parent death, lock and foreground predicates without AppKit or authentication. Never include the test main in the helper.

The synthetic tests do not prove GUI presentation, actual locked-screen detection, OS authentication behavior, a positive signature match, installation integrity or the host's startup timeout. Verify those separately after approval. A host that times out waiting for MCP initialization must stop the attempt, never skip confirmation.

## Attended acceptance required before live use

These items remain **unproven**. Obtain explicit approval for the attended checks first. Use synthetic cards and test data. Record only outcomes, never screen contents or credentials.

- [ ] **Installation integrity.** Independently verify the protected release, bootstrap, dependencies, pins and ancestors. Confirm that a writable or linked dependency, including an ACL exception, stops launch before SDK import.
- [ ] **Positive signature match.** Verify the approved helper passes the pinned CDHash check and that a changed, unsigned or substituted executable fails.
- [ ] **GUI and environment.** On the intended host, confirm AppKit presents the full key, identifiers, page keys, policy, expiry and warning without clipping. Confirm a too-small or obscured window refuses. Exercise both AppKit and LocalAuthentication with the launcher's empty environment and no HOME. If a variable is essential, stop and review a minimal fixed value in the launcher. Never inherit the host environment.
- [ ] **Lock detection.** Check locked, switched, sleeping and absent console sessions, including locking during confirmation. Verify loss of the helper or parent stops the attempt.
- [ ] **LocalAuthentication.** Check fresh device-owner authentication, password fallback, cancellation, timeout and no reuse on a second launch. Confirm typing or clicking alone cannot authorize anything.
- [ ] **Host lifecycle.** Verify the host can wait for the prompt and that exit or stdio closure cancels it. Confirm that no prompt text or reply appears in MCP traffic or recorded logs.

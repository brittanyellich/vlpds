# Attended login-only check

Use a verified release and a private terminal with no browser automation.
Check the actual vault policy, public flags, membership and browser routing
before starting. Use a clean, dedicated reader profile as the default browser.
Record both accounts' Connected apps baselines and the pair's last use.
The OAuth read grant covers the whole vault, including messages. The restriction
to discovery is enforced by this client. It cannot constrain a stolen key.

Prepare the private pair-v2 page card and port registry described in README.md.
Set loginOnly to true, pages to a single owner-approved unused key in an array
and expires to a UTC epoch second at most 300 seconds ahead. Omit tool, policy,
closure, rkey and expected. Use new private receipt references and an empty
0700 receipt directory. Do not use a comparison card or a persistent host.

    /absolute/verified/node vault-login-review.mjs /absolute/private/login.json

Compare every term and all 43 fingerprint characters on the verified owner
page. Approve only the intended pair with password and second factor, then
type APPROVED. Sign in as the reader. After discovery record last use privately.
Withdraw the exact pair immediately and type WITHDRAWN only on confirmed
success. The client checks denial of discovery and refresh before expiry
and within 60 seconds of confirmation, then requests OAuth revocation.

Require access 401, refresh 400 invalid_grant, a revoke acknowledgement,
and a private discovery-only-zero-tool-calls receipt. On any failure stop.
Always check both Connected apps baselines, withdraw residual approval,
remove trial grants and retain private receipts. Report any unexpected
activity or data. No automatic retry. This check does not validate page reads.

#!/bin/sh
# Run from the client directory. Only top-level offline-login-*.test.mjs may reference
# test/offline-login/. That directory is a synthetic rehearsal, not an operator tool.
set -eu
cd "$(git rev-parse --show-toplevel)"
client=tools/mcp-record-client
if git grep -nF 'offline-login/' -- \
    '*.js' '*.mjs' '*.cjs' '*.ts' '*.tsx' '*.jsx' '*.mts' '*.cts' '*.json' '*.sh' \
    ":(exclude,glob)$client/offline-login-*.test.mjs" \
    ":(exclude)$client/check-offline-login-imports.sh"; then
  echo 'Unexpected offline-login reference' >&2
  exit 1
else
  result=$?
  [ "$result" = 1 ] || exit "$result"
fi

#!/bin/sh
# Run from the client directory. Include tracked sources across the repository.
set -eu
cd "$(git rev-parse --show-toplevel)"
client=tools/mcp-record-client
if git grep -nE "['\"][^'\"]*(test/fixtures/|offline-chat-state[.]mjs)" -- \
    '*.js' '*.mjs' '*.cjs' '*.ts' '*.tsx' '*.jsx' '*.mts' '*.cts' \
    ":(exclude,glob)$client/offline-chat-*.test.mjs"; then
  echo 'Unexpected test fixture reference' >&2
  exit 1
else
  result=$?
  [ "$result" = 1 ] || exit "$result"
fi

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const workflow = readFileSync(new URL('../../../.github/workflows/cloudflare-complete-deploy.yml', import.meta.url), 'utf8');
const script = workflow.split('        run: |\n')[1];

function complete({ mode = 'normal', restartCurrent = false, digest = 'b'.repeat(64) } = {}) {
  const mock = `
curl() {
  local arg method=GET
  for arg in "$@"; do
    if [ "$arg" = POST ]; then method=POST; fi
  done
  local prefix="registry.cloudflare.com/$ACCOUNT_ID/vlpds@sha256:"
  local expected="$prefix$DIGEST"
  local prior="$prefix"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
  case "$arg" in
    */_health)
      if [ "$MODE" = already ] || [ -e switched ]; then printf '{"version":"1.3.0+%s"}' "$REVISION"
      else printf '{"version":"1.3.0+older"}'; fi;;
    */status)
      local desired="$expected" current="$prior"
      if [ "$MODE" = mismatch ]; then desired="$prior"; fi
      if [ "$MODE" = already ] || [ "$MODE" = staleRevision ] || [ -e switched ]; then current="$expected"; fi
      printf '{"desired":"%s","current":"%s","running":true}' "$desired" "$current";;
    */restart)
      [ "$method" = POST ] && [[ "$*" == *"X-Deploy-Image: $expected"* ]] || return 1
      echo attempted >&2
      if [ "$MODE" = unacknowledged ]; then return 28; fi
      touch switched
      printf 202;;
    */account) printf '<script src="%s"></script>' "$UI_ASSET";;
    *"$UI_ASSET") printf 'fixture';;
    *) return 1;;
  esac
}
sleep() { :; }
`;
  return spawnSync('bash', ['-c', 'scratch=$(mktemp -d)\ntrap \'rm -rf "$scratch"\' EXIT\ncd "$scratch"\n' + mock + script], {
    encoding: 'utf8',
    env: { ...process.env, ACCOUNT_ID: 'a'.repeat(32), DEPLOY_TOKEN: 'c'.repeat(64),
      DIGEST: digest, REVISION: 'd'.repeat(40), UI_ASSET: '/assets/index-fixture.js', MODE: mode, RESTART_CURRENT: String(restartCurrent) },
  });
}

test('restart-only workflow switches the exact desired image once and checks public health and UI', () => {
  const result = complete();
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stderr.trim(), 'attempted');
  assert.match(result.stdout, /Verified PDS revision/);
});

test('restart-only workflow refuses drift and invalid input and skips an already verified image', () => {
  const mismatch = complete({ mode: 'mismatch' });
  assert.equal(mismatch.status, 1);
  assert.match(mismatch.stderr, /Restart was not requested/);
  const invalid = complete({ digest: 'latest' });
  assert.equal(invalid.status, 1);
  assert.match(invalid.stderr, /Invalid deployment receipt/);
  const already = complete({ mode: 'already' });
  assert.equal(already.status, 0, already.stderr);
  assert.equal(already.stderr, '');
  assert.match(already.stdout, /already live/);
});

test('an unacknowledged restart is attempted only once', () => {
  const result = complete({ mode: 'unacknowledged' });
  assert.equal(result.status, 1);
  assert.equal(result.stderr.match(/attempted/g)?.length, 1);
  assert.match(result.stderr, /Inspect production status/);
});

test('explicit same-image maintenance requires a matching live receipt', () => {
  const result = complete({ mode: 'already', restartCurrent: true });
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stderr.trim(), 'attempted');
  for (const mode of ['normal', 'mismatch', 'staleRevision']) {
    const refused = complete({ mode, restartCurrent: true });
    assert.equal(refused.status, 1);
    assert.doesNotMatch(refused.stderr, /attempted/);
  }
});

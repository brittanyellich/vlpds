import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const workflow = readFileSync(new URL('../../../.github/workflows/cloudflare-deploy.yml', import.meta.url), 'utf8');
const step = workflow.split('      - name: Switch container image gracefully\n')[1]
  .split('\n      - name:')[0].split('        run: |\n')[1];
const image = 'registry.cloudflare.com/example/vlpds@sha256:' + 'a'.repeat(64);

function runSwitch(t, matchAt) {
  const cwd = mkdtempSync(join(tmpdir(), 'vlpds-switch-'));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  cpSync(fileURLToPath(new URL('../scripts/', import.meta.url)), join(cwd, 'scripts'), { recursive: true });
  writeFileSync(join(cwd, '.ci-deployment.json'), JSON.stringify({ containers: [{ images: { pds: { image } } }] }));
  const mock = `
count=0
curl() {
  local arg
  for arg in "$@"; do :; done
  case "$arg" in
    */status)
      count=$((count + 1))
      echo "$count" >> status-calls
      if [ "$count" -eq "$MATCH_AT" ]; then
        printf '{"desired":"%s","running":true,"current":"old"}' "$IMAGE"
      else
        printf '{"desired":"registry.cloudflare.com/other/vlpds@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","running":true,"current":"did:plc:private"}'
      fi
      ;;
    */restart)
      [[ "$*" == *"X-Deploy-Image: $IMAGE"* ]] || return 1
      echo restart >> status-calls
      ;;
    *) return 1 ;;
  esac
}
sleep() { :; }
`;
  const result = spawnSync('bash', ['-c', mock + step], {
    cwd, encoding: 'utf8',
    env: { ...process.env, RUNNER_TEMP: cwd, OPERATION: 'deploy', DEPLOY_TOKEN: 'fixture',
      GITHUB_SHA: 'c'.repeat(40), GITHUB_ENV: join(cwd, 'github-env'), IMAGE: image, MATCH_AT: String(matchAt) },
  });
  const calls = readFileSync(join(cwd, 'status-calls'), 'utf8').trim().split('\n');
  return { result, calls };
}

test('deployment waits through successful stale status reads before requesting restart', (t) => {
  const { result, calls } = runSwitch(t, 3);
  assert.equal(result.status, 0, result.stderr + calls.join(","));
  assert.deepEqual(calls, ['1', '2', '3', 'restart']);
});

test('deployment refuses restart if the exact pinned image never appears', (t) => {
  const { result, calls } = runSwitch(t, 0);
  assert.equal(result.status, 1);
  assert.match(result.stderr, /Restart was not requested/);
  assert.deepEqual(calls, Array.from({ length: 81 }, (_, i) => String(i + 1)));
});

test('late propagation logs only digest and revision, never restart on a digest alone', (t) => {
  const { result, calls } = runSwitch(t, 22);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(calls.length, 23);
  assert.equal(calls.at(-1), 'restart');
  assert.ok(result.stderr.includes('revision=' + 'c'.repeat(40)));
  assert.ok(result.stderr.includes('expected=sha256:' + 'a'.repeat(64)));
  assert.ok(result.stderr.includes('observed=sha256:' + 'a'.repeat(64)));
  assert.match(result.stderr, /current=unknown/);
  assert.doesNotMatch(result.stderr, /registry|example|other|did:|fixture/);
});

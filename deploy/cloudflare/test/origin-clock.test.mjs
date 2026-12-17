import test from 'node:test';
import assert from 'node:assert/strict';
import { clockBounds } from '../scripts/check-origin-clock.mjs';

const headers = (remaining) => new Headers({
  'ratelimit-policy': '3000;w=300',
  'ratelimit-reset': '1300',
  'ratelimit-remaining': remaining,
});

test('brackets clock drift including transport time and whole-second rounding', () => {
  assert.deepEqual(clockBounds(headers('2999'), 1008440, 1008670), { minLagMs: 7440, maxLagMs: 8670 });
  assert.deepEqual(clockBounds(headers('2999'), 1000000, 1000123), { minLagMs: -1000, maxLagMs: 123 });
});

test('does not infer drift from a reused window or missing headers', () => {
  assert.equal(clockBounds(headers('2998'), 1008440, 1008670), null);
  assert.equal(clockBounds(new Headers(), 1008440, 1008670), null);
});

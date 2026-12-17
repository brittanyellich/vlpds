// Compare the PDS fixed-window counter (SystemTime) with a synced operator clock.
// Cloudflare can replace Date. Do not send credentials or log response headers.
import { pathToFileURL } from 'node:url';

const endpoint = 'https://pds.crate.social/xrpc/com.atproto.server.describeServer';

export function clockBounds(headers, start, end) {
  const policy = headers.get('ratelimit-policy')?.match(/^(\d+);\s*w=(\d+)$/);
  const reset = Number(headers.get('ratelimit-reset'));
  const remaining = headers.get('ratelimit-remaining');
  if (!policy || !Number.isSafeInteger(reset) || reset <= 0 || remaining === null ||
      !/^\d+$/.test(remaining) || Number(remaining) !== Number(policy[1]) - 1 ||
      Number(policy[2]) !== 300 || end < start) return null;
  // The reset header truncates milliseconds. The request was processed
  // somewhere inside the round trip that opened this window.
  const origin = (reset - Number(policy[2])) * 1000;
  return { minLagMs: start - origin - 1000, maxLagMs: end - origin };
}

async function main() {
  const start = Date.now();
  const response = await fetch(endpoint, { redirect: 'error', signal: AbortSignal.timeout(10000) });
  const end = Date.now();
  await response.body?.cancel();
  if (!response.ok) throw new Error('PDS returned HTTP ' + response.status);
  const bounds = clockBounds(response.headers, start, end);
  if (!bounds) {
    console.error('Inconclusive. Only the first request in a fresh five-minute window measures the origin clock.');
    process.exitCode = 2;
    return;
  }
  console.log(JSON.stringify(bounds));
  if (bounds.minLagMs > 5000 || bounds.maxLagMs < -5000) process.exitCode = 1;
  else if (bounds.maxLagMs > 5000 || bounds.minLagMs < -5000) process.exitCode = 2;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await main();

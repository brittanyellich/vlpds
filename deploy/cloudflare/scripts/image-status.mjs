// Diagnostics only. The restart gate still compares full image references.
import { readFileSync } from 'node:fs';

function read(path) {
  try { return JSON.parse(readFileSync(path, 'utf8')); }
  catch { return null; }
}

function digest(image) {
  return typeof image === 'string'
    ? image.match(/@(sha256:[a-f0-9]{64})$/)?.[1] ?? 'unknown'
    : 'unknown';
}

const expected = read('.ci-deployment.json')?.containers?.[0]?.images?.pds?.image;
const status = read(process.argv[2]);
const sha = process.env.GITHUB_SHA;
const revision = /^[a-f0-9]{40}$/.test(sha) ? sha : 'unknown';
console.error(`workflow_revision=${revision} expected=${digest(expected)} observed=${digest(status?.desired)} current=${digest(status?.current)}`);

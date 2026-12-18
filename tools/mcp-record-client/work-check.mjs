// Local, single-use check. The caller pins the snapshot, never an MCP argument.
import { boundedFetch, withGrant } from './login.mjs'
import { workPlan, compare } from './space-check.mjs'

try {
  let input = ''
  for await (const chunk of process.stdin) {
    input += chunk
    if (input.length > 65536) throw new Error()
  }
  const check = workPlan(JSON.parse(input))
  const { base, did, scope } = check
  await withGrant(base, did, scope, boundedFetch(base, did), session => compare(session, check),
    undefined, link => console.error('Approve read_self for all your records in one Space locally:', link))
  console.log('Verified own records:', check.targets.length, 'Revocation requested.')
} catch {
  console.error('Check incomplete. Verify the selected Space, account, consent and snapshot.')
  process.exitCode = 1
}

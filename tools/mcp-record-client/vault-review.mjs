// Trusted operator terminal only. No MCP registration or model-facing output.
import { open } from 'node:fs/promises'
import { constants } from 'node:fs'
import { createInterface } from 'node:readline/promises'
import { execFile } from 'node:child_process'
import { trial } from './vault-card.mjs'

async function run() {
  if (!process.stdin.isTTY || !process.stdout.isTTY || process.execArgv.length ||
      process.env.NODE_OPTIONS !== undefined || process.argv.length !== 3 ||
      process.platform !== 'darwin') throw Error()
  const file = await open(process.argv[2], constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
  let card
  try {
    const st = await file.stat()
    if (!st.isFile() || st.uid !== process.getuid() || (st.mode & 0o777) !== 0o600 ||
        st.nlink !== 1 || st.size > 16384) throw Error()
    card = JSON.parse(await file.readFile('utf8'))
  } finally {
    await file.close()
  }
  await trial(card, link => {
    // Open only the SDK's random local start path. No OAuth credentials on argv.
    execFile('/usr/bin/open', [link], () => {})
  }, async jkt => {
    const tty = createInterface({ input: process.stdin, output: process.stdout, historySize: 0 })
    try {
      const answer = await tty.question(
        'Client fingerprint: ' + jkt + '\nReview at your trusted PDS /account/vault-approval.\n' +
        'After owner approval, type APPROVED to continue to agent sign-in. Anything else cancels. ',
        { signal: AbortSignal.timeout(300000) })
      return answer === 'APPROVED'
    } finally {
      tty.close()
    }
  })
  console.log('Snapshot matched. Verify revocation at the issuer.')
}
run().catch(() => {
  console.error('Stopped. Check approval, grant and receipt before any new attempt.')
  process.exitCode = 1
})

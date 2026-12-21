// Trusted operator terminal only. No MCP registration or model-facing output.
import { open } from 'node:fs/promises'
import { constants } from 'node:fs'
import { createInterface } from 'node:readline/promises'
import { execFile } from 'node:child_process'
import { trial, plan } from './vault-card.mjs'
import { checkPorts, displayPair } from './vault-pair.mjs'
import { closeOnce } from './vault-close-once.mjs'
import { userInfo } from 'node:os'
import { join } from 'node:path'

async function run() {
  if (!process.stdin.isTTY || !process.stdout.isTTY || process.execArgv.length ||
      process.env.NODE_OPTIONS !== undefined || process.argv.length !== 3 ||
      process.platform !== 'darwin') throw Error()
  const card = plan(await load(process.argv[2]))
  checkPorts(card, await load(join(userInfo().homedir, '.config', 'vlpds', 'vault-ports.json')))
  const policy = card.pages?.map(p => p.rkey) ?? (card.rkey ? [card.rkey] : card.policy)
  const display = { ...card, pages: policy, mode: 'pair-v2' }
  const openBrowser = link => execFile('/usr/bin/open', [link], () => {})
  const confirm = jkt => prompt(displayPair(display, jkt) +
    '\nAfter matching and approving, type APPROVED here to sign in: ', 'APPROVED')
  if (card.closure !== undefined) {
    if (!['withdraw', 'oauth'].includes(card.closure)) throw Error()
    const result = await closeOnce(card, openBrowser, confirm, card.closure,
      () => prompt('Withdraw this pair in the owner UI. After confirmed success type WITHDRAWN: ', 'WITHDRAWN'),
      message => console.log(message))
    if (result !== 1) throw Error()
    return
  }
  await trial(card, openBrowser, confirm, (rkey, ok) => console.log(rkey, ok ? 'match' : 'mismatch'))
  console.log('Snapshot matched. Verify revocation at the issuer.')
}

async function prompt(message, word) {
  const tty = createInterface({ input: process.stdin, output: process.stdout, historySize: 0 })
  try {
    return (await tty.question(message, { signal: AbortSignal.timeout(300000) })) === word
  } finally {
    tty.close()
  }
}

async function load(path) {
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
  try {
    const st = await file.stat()
    if (!st.isFile() || st.uid !== process.getuid() || (st.mode & 0o777) !== 0o600 ||
        st.nlink !== 1 || st.size > 16384) throw Error()
    return JSON.parse(await file.readFile('utf8'))
  } finally {
    await file.close()
  }
}
run().catch(() => {
  console.error('Stopped. Check approval, grant and receipt before any new attempt.')
  process.exitCode = 1
})

// Trusted operator terminal only. No MCP registration or model-facing output.
import { open } from 'node:fs/promises'
import { constants } from 'node:fs'
import { createInterface } from 'node:readline/promises'
import { execFile } from 'node:child_process'
import { loginOnly, loginPlan } from './vault-login-only.mjs'
import { checkPorts, displayPair } from './vault-pair.mjs'
import { userInfo } from 'node:os'
import { join } from 'node:path'

async function run() {
  if (!process.stdin.isTTY || !process.stdout.isTTY || process.execArgv.length ||
      process.env.NODE_OPTIONS !== undefined || process.argv.length !== 3 ||
      process.platform !== 'darwin') throw Error()
  const card = loginPlan(await load(process.argv[2]))
  checkPorts(card, await load(join(userInfo().homedir, '.config', 'vlpds', 'vault-ports.json')))
  const deadline = AbortSignal.timeout(Math.max(0, card.expires * 1000 - Date.now()))
  const openBrowser = link => execFile('/usr/bin/open', [link], () => {})
  const confirm = jkt => prompt('LOGIN ONLY. No tool calls. Check the dedicated empty reader browser.\n' +
    displayPair(card, jkt) + '\nAfter matching and approving, type APPROVED here to sign in: ', 'APPROVED', deadline)
  await loginOnly(card, openBrowser, confirm, () => prompt(
    'Record lastUsed privately. Withdraw this exact pair now. After success type WITHDRAWN: ', 'WITHDRAWN', deadline))
  console.log('Identity and tools/list verified. Access 401. Refresh 400 invalid_grant. Stopped.')
}

async function prompt(message, word, signal) {
  const tty = createInterface({ input: process.stdin, output: process.stdout, historySize: 0 })
  try {
    return (await tty.question(message, { signal })) === word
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

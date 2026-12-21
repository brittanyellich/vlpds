// Operator starts one foreground process per pair with a controlling terminal.
// Stdio belongs exclusively to MCP. Prompts never use stdout, stderr or the model.
import { userInfo } from 'node:os'
import { join } from 'node:path'
import { constants } from 'node:fs'
import { open } from 'node:fs/promises'
import { createInterface } from 'node:readline/promises'
import { execFile } from 'node:child_process'
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js'
import { servePair } from './vault-pair.mjs'

async function readPrivate(path) {
  const f = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
  try {
    const st = await f.stat()
    if (!st.isFile() || st.uid !== process.getuid() || (st.mode & 0o777) !== 0o600 ||
        st.nlink !== 1 || st.size > 16384) throw Error()
    return JSON.parse(await f.readFile('utf8'))
  } finally {
    await f.close()
  }
}

async function run() {
  if (process.argv.length !== 3 || process.execArgv.length || process.env.NODE_OPTIONS !== undefined ||
      process.platform !== 'darwin' || process.stdin.isTTY || process.stdout.isTTY) throw Error()
  const card = await readPrivate(process.argv[2])
  const ports = await readPrivate(join(userInfo().homedir, '.config', 'vlpds', 'vault-ports.json'))
  const stop = new AbortController()
  for (const event of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.once(event, () => stop.abort())
  process.stdin.once('end', () => stop.abort())
  await servePair(card, new StdioServerTransport(), link => {
    execFile('/usr/bin/open', [link], err => { if (err) stop.abort() })
  }, async display => {
    const tty = await open('/dev/tty', 'r+')
    const input = tty.createReadStream({ autoClose: false })
    const rl = createInterface({ input, terminal: false })
    try {
      await tty.write(display + '\nAfter matching and approving, type APPROVED here to sign in: ')
      const answer = await rl.question('', { signal: AbortSignal.any([stop.signal, AbortSignal.timeout(300000)]) })
      return answer === 'APPROVED'
    } finally {
      rl.close()
      input.destroy()
      await tty.close()
    }
  }, stop.signal, ports)
}
run().catch(() => {
  console.error('Vault session stopped. Check consent and revocation privately.')
  process.exitCode = 1
})

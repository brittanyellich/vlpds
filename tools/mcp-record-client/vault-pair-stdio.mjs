// Explicit attended modes only. Never fall back between them.
// Stdio belongs exclusively to MCP. Prompts never use stdout, stderr or the model.
import { userInfo } from 'node:os'
import { join } from 'node:path'
import { constants } from 'node:fs'
import { isatty } from 'node:tty'
import { open } from 'node:fs/promises'
import { createInterface } from 'node:readline/promises'
import { execFile } from 'node:child_process'
import { nativeConfirmation, pendingInput, verifyInstallation } from './vault-attended.mjs'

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
  const native = process.argv[2] === '--native'
  if (process.argv.length !== (native ? 4 : 3) || process.execArgv.length || process.env.NODE_OPTIONS !== undefined ||
      process.platform !== 'darwin' || process.stdin.isTTY || process.stdout.isTTY) throw Error()
  // Fail before reading private inputs, discovery or displaying any request.
  if (native) verifyInstallation()
  else {
    const terminal = await open('/dev/tty', 'r+').catch(() => null)
    if (!terminal || !isatty(terminal.fd)) {
      await terminal?.close()
      console.error('Controlling terminal required. No approval started.')
      process.exitCode = 1
      return
    }
    await terminal.close()
  }
  // Do not evaluate the SDK or its transitive dependencies before preflight.
  const { StdioServerTransport } = await import('@modelcontextprotocol/sdk/server/stdio.js')
  const { servePair } = await import('./vault-pair.mjs')
  const card = await readPrivate(process.argv[native ? 3 : 2])
  const ports = await readPrivate(join(userInfo().homedir, '.config', 'vlpds', 'vault-ports.json'))
  const stop = new AbortController()
  for (const event of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.once(event, () => stop.abort())
  process.stdin.once('end', () => stop.abort())
  const input = native ? pendingInput(process.stdin, stop) : process.stdin
  try {
    await servePair(card, new StdioServerTransport(input), link => {
      execFile('/usr/bin/open', [link], err => { if (err) stop.abort() })
    }, native ? nativeConfirmation(card, stop.signal) : async display => {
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
  } finally {
    if (native) process.stdin.destroy()
  }
}
run().catch(() => {
  console.error('Vault session stopped. Check consent and revocation privately.')
  process.exitCode = 1
})

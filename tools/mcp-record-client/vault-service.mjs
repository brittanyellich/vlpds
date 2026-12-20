// launchd shim passes exactly one caller and one private operator connection.
import { Socket } from 'node:net'
import { lstat, readFile, realpath } from 'node:fs/promises'
import { pathToFileURL } from 'node:url'
import { isolatedRead } from './vault-card.mjs'

export async function line(socket, limit, timeout) {
  socket.setTimeout(timeout, () => socket.destroy())
  let bytes = 0
  const chunks = []
  for await (const chunk of socket.iterator({ destroyOnReturn: false })) {
    bytes += chunk.length
    if (bytes > limit) break
    chunks.push(chunk)
    const end = chunk.indexOf(10)
    if (end < 0) continue
    if (end !== chunk.length - 1) break
    socket.setTimeout(0)
    return new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks).subarray(0, -1))
  }
  throw Error('Invalid request')
}

async function serve() {
  const base = process.argv[2]
  if (!/^\/Library\/AgentReaders\/[a-z][a-z0-9]{0,17}$/.test(base) || process.getuid() === 0)
    throw Error()
  const file = base + '/card.json'
  const stat = await lstat(file)
  if (!stat.isFile() || stat.uid !== 0 || stat.nlink !== 1 || stat.size > 8192 ||
      (stat.mode & 0o777) !== 0o640 || await realpath(file) !== file) throw Error()
  const card = JSON.parse(await readFile(file, 'utf8'))
  if (card.auditDirectory !== base + '/state') throw Error()
  const caller = new Socket({ fd: 3, readable: true, writable: true, allowHalfOpen: true })
  const owner = new Socket({ fd: 4, readable: true, writable: true, allowHalfOpen: true })
  try {
    const request = JSON.parse(await line(caller, 512, 5000))
    const data = await isolatedRead(card, request, {
      enrol: async (jkt) => {
        owner.write('DPoP thumbprint ' + jkt + '\nAfter owner approval type approved\n')
        return await line(owner, 16, 300000) === 'approved'
      },
      open: (link) => owner.write('Open privately ' + link + '\n'),
    })
    // Return only the exact reviewed snapshot, after the revocation acknowledgement.
    caller.end(JSON.stringify({ untrusted: data }) + '\n')
  } catch {
    caller.end('{"error":"unavailable"}\n')
    process.exitCode = 1
  } finally {
    owner.end()
    caller.destroySoon()
    owner.destroySoon()
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.umask(0o077)
  process.on('uncaughtException', () => process.exit(1))
  setTimeout(() => process.exit(1), 12 * 60_000).unref()
  await serve().catch(() => { process.exitCode = 1 })
}

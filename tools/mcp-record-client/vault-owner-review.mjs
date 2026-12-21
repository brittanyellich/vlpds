// Private owner terminal only. No tool registration or default network action.
import { randomUUID } from 'node:crypto'
import { open, lstat, realpath, link, unlink } from 'node:fs/promises'
import { constants } from 'node:fs'
import { dirname, join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { execFile } from 'node:child_process'
import { createInterface } from 'node:readline/promises'
import { boundedFetch, withGrant } from './login.mjs'
import { ownerSource } from './shared-check.mjs'
import { exportPins, ownerPlan, refusalCode } from './vault-owner-export.mjs'

function requireSafe(ok) { if (!ok) throw Error('Owner verification stopped') }

export async function savePins(dir, result) {
  const st = await lstat(dir)
  requireSafe(st.isDirectory() && st.uid === process.getuid() && (st.mode & 0o777) === 0o700 &&
    await realpath(dir) === dir)
  const directory = await open(dir, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW)
  try {
    const temp = join(dir, '.owner-pins.' + randomUUID() + '.tmp')
    const file = await open(temp, 'wx', 0o600)
    try {
      try {
        await file.writeFile(JSON.stringify(result))
        await file.sync()
      } finally { await file.close() }
      // Publish the complete file without replacing a concurrent export.
      await link(temp, join(dir, 'owner-pins.json'))
    } finally { await unlink(temp) }
    await directory.sync()
  } finally { await directory.close() }
}

async function run() {
  requireSafe(process.platform === 'darwin' && process.stdin.isTTY && process.stdout.isTTY &&
    !process.execArgv.length && process.env.NODE_OPTIONS === undefined &&
    process.argv.length === 4 && process.argv[2] === '--owner-snapshot')
  const path = process.argv[3], dir = dirname(path)
  const st = await lstat(dir)
  requireSafe(st.isDirectory() && st.uid === process.getuid() && (st.mode & 0o777) === 0o700 &&
    await realpath(dir) === dir)
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
  let c
  try {
    const stat = await file.stat()
    requireSafe(stat.isFile() && stat.uid === process.getuid() && stat.nlink === 1 &&
      (stat.mode & 0o777) === 0o600 && stat.size <= 16384)
    c = JSON.parse(await file.readFile('utf8'))
  } finally { await file.close() }
  requireSafe(Object.keys(c).sort().join(',') === 'agent,issuer,owner,port,roster,selected,skey')
  await lstat(join(dir, 'owner-pins.json')).then(() => requireSafe(false),
    err => requireSafe(err.code === 'ENOENT'))
  const { space, scope } = ownerPlan(c)
  const base = c.issuer
  requireSafe(typeof base === 'string' && /^https:\/\/[a-z0-9.-]+$/.test(base) &&
    new URL(base).origin === base && Number.isInteger(c.port) && c.port >= 1024 && c.port < 49152)
  const terminal = createInterface({ input: process.stdin, output: process.stdout, historySize: 0 })
  try {
    requireSafe(await terminal.question(
      'This process can read the whole vault. Other programs and agents under this Mac user could read its memory, including content and keys.\n' +
      'Stop if any agent or automation is attached to your default browser.\n' +
      'Owner-only whole-vault read including channels. Check issuer, vault, reader and pins.\n' +
      [base, space, c.agent, c.selected.join(', ')].join('\n') + '\nType EXPORT to continue: ',
      { signal: AbortSignal.timeout(60000) }) === 'EXPORT')
  } finally { terminal.close() }
  let result, revoked = false
  const send = async req => {
    const url = new URL(req.url)
    if (req.method === 'POST') {
      requireSafe(url.origin === base && !url.search &&
        ['/oauth/par','/oauth/token','/oauth/revoke','/xrpc/com.atproto.space.authorizeSpaceSync'].includes(url.pathname))
      if (url.pathname === '/oauth/token')
        requireSafe(new URLSearchParams(await req.clone().text()).get('grant_type') === 'authorization_code')
      if (url.pathname === '/oauth/par')
        requireSafe(new URLSearchParams(await req.clone().text()).get('scope') === scope)
    } else {
      requireSafe(req.method === 'GET')
      if (url.origin === base && url.pathname.startsWith('/xrpc/')) {
        requireSafe(['space.getSpace', 'memberspace.listMembers', 'space.getDelegationToken',
          'space.listWriters', 'space.listRecords'].some(name => url.pathname === '/xrpc/com.atproto.' + name) &&
          url.searchParams.get('space') === space && url.searchParams.getAll('space').length === 1)
      } else requireSafe(!req.headers.has('authorization') && (url.origin === 'https://plc.directory' ||
        (url.origin === base && ['/.well-known/oauth-protected-resource',
          '/.well-known/oauth-authorization-server'].includes(url.pathname))))
    }
    const res = await fetch(req, { redirect: 'error', signal: AbortSignal.timeout(15000) })
    if (req.method === 'POST' && url.pathname === '/oauth/revoke') revoked = res.status === 200
    return res
  }
  await withGrant(base, c.owner, scope, boundedFetch(base, c.owner, send), async session => {
    const api = await ownerSource(session, { base, owner: c.owner, did: c.owner, space, scope }, send)
    result = await exportPins(c, api)
  }, undefined, link => execFile('/usr/bin/open', [link], () => {}), c.port)
  requireSafe(result && revoked)
  await savePins(dir, result)
  console.log('Private pins saved. Verify owner grant closure at the issuer.')
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  run().catch(error => {
    console.error('Owner export stopped (' + refusalCode(error) + '). Discard partial output and verify grant cleanup.')
    process.exitCode = 1
  })
}

// Prototype only. A reviewed root-owned release must supply these build pins.
// They are intentionally not configurable by a card, MCP request, flag or environment.
import { createHash, randomBytes } from 'node:crypto'
import { spawn, execFileSync } from 'node:child_process'
import fs from 'node:fs'
import { PassThrough } from 'node:stream'
import { dirname, isAbsolute, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const pins = null
const helper = '/Library/PrivilegedHelperTools/vlpds-vault-confirm'
const launcher = fileURLToPath(new URL('./vault-pair-stdio.mjs', import.meta.url))
const sha = value => createHash('sha256').update(value).digest('hex')
const refuse = () => { throw Error('Owner confirmation unavailable') }

function protectedEntry(path) {
  const st = fs.lstatSync(path)
  if (st.uid !== 0 || (st.mode & 0o022) || !(st.isDirectory() || (st.isFile() && st.nlink === 1))) refuse()
  // Mode bits alone do not catch an ACL granting this user write access.
  try { fs.accessSync(path, fs.constants.W_OK) } catch (e) {
    if (e.code === 'EACCES' || e.code === 'EROFS') return st
    throw e
  }
  refuse()
}

function protectedPath(path, directory = false) {
  if (!isAbsolute(path) || fs.realpathSync(path) !== path) refuse()
  for (let part = path; ; part = dirname(part)) {
    if (protectedEntry(part).isDirectory() !== (part !== path || directory)) refuse()
    if (part === '/') break
  }
}

// Detection only. The bootstrap and these checks must themselves be installed
// in a protected tree. No exclusions, including hidden entries or node_modules.
export function verifyReleaseTree(root) {
  if (root === '/') refuse()
  protectedPath(root, true)
  const pending = [root]
  while (pending.length) {
    const dir = pending.pop()
    for (const name of fs.readdirSync(dir)) {
      const child = join(dir, name)
      if (protectedEntry(child).isDirectory()) pending.push(child)
    }
  }
}

export function verifyInstallation() {
  if (!pins || process.getuid() === 0 || process.execPath !== pins.node || process.argv[1] !== launcher ||
      launcher !== pins.launcher || pins.helper !== helper || !/^[0-9a-f]{40}$/.test(pins.cdhash)) refuse()
  if (join(pins.releaseRoot, 'tools/mcp-record-client/vault-pair-stdio.mjs') !== launcher) refuse()
  verifyReleaseTree(pins.releaseRoot)
  for (const path of [process.execPath, launcher, fileURLToPath(import.meta.url), helper]) protectedPath(path)
  if (sha(fs.readFileSync(launcher)) !== pins.launcherHash || sha(fs.readFileSync(process.execPath)) !== pins.nodeHash) refuse()
  verifySignature(helper, pins.cdhash)
}

export function verifySignature(path, cdhash) {
  if (path !== helper) refuse()
  checkCodeSignature(path, cdhash)
}

export function checkCodeSignature(path, cdhash) {
  if (!isAbsolute(path) || !/^[0-9a-f]{40}$/.test(cdhash)) refuse()
  execFileSync('/usr/bin/codesign', ['--verify', '--strict', '-R=cdhash H"' + cdhash + '"', path],
    { env: {}, cwd: '/', stdio: 'ignore', timeout: 5000 })
}

// No PATH lookup, inherited environment, payload arguments or MCP descriptors.
export function helperOptions() {
  return { stdio: ['pipe', 'pipe', 'ignore'], cwd: '/', env: {} }
}

function frame(value) {
  const body = Buffer.from(JSON.stringify(value))
  const header = Buffer.alloc(4)
  header.writeUInt32BE(body.length)
  return Buffer.concat([header, body])
}

// This primitive only checks framing and binding. The launcher supplies the
// verified helper. Neither an acknowledgement nor a digest grants access.
export function exchange(child, display, signal) {
  return new Promise(resolve => {
    if (typeof display !== 'string' || !display || Buffer.byteLength(display) > 16384 || /[^\x20-\x7e\n]/.test(display)) {
      child.kill('SIGKILL')
      return resolve(false)
    }
    const nonce = randomBytes(32).toString('hex')
    const request = frame({ nonce, display })
    // Canonical, sorted JSON. Exact bytes also reject duplicate keys, tails,
    // noncanonical encodings, extra frames and any alternative decision.
    const expected = frame({ decision: 'approve', digest: sha(Buffer.from(display)), nonce })
    let reply = Buffer.alloc(0)
    let finished = false
    let ended = false
    function finish(ok) {
      if (finished) return
      finished = true
      signal.removeEventListener('abort', abort)
      if (!ok) child.kill('SIGKILL')
      resolve(ok)
    }
    const abort = () => finish(false)
    child.once('error', abort)
    child.stdin.once('error', abort)
    child.stdout.once('error', abort)
    child.stdout.once('end', () => { ended = true })
    child.stdout.on('data', chunk => {
      if (finished) return
      if (reply.length + chunk.length > 260) return abort()
      reply = Buffer.concat([reply, chunk])
      if (!expected.subarray(0, reply.length).equals(reply)) abort()
    })
    child.once('close', (code, reason) =>
      finish(!signal.aborted && ended && code === 0 && !reason && reply.equals(expected)))
    signal.addEventListener('abort', abort, { once: true })
    if (signal.aborted) return abort()
    child.stdin.end(request)
  })
}

export function nativeConfirmation(card, shutdown) {
  if (!Array.isArray(card.pages) || card.pages.length < 1 || card.pages.length > 6) refuse()
  if (!Number.isSafeInteger(card.expires)) refuse()
  const deadline = Math.min(Date.now() + 300000, card.expires * 1000)
  let attempted = false
  return async display => {
    if (attempted || shutdown.aborted || Date.now() >= deadline) return false
    attempted = true
    verifyInstallation()
    const wait = Math.min(120000, deadline - Date.now())
    if (wait <= 0 || shutdown.aborted) return false
    const until = Date.now() + wait
    const signal = AbortSignal.any([shutdown, AbortSignal.timeout(wait)])
    const child = spawn(helper, [], helperOptions())
    return await exchange(child, display, signal) && !signal.aborted && Date.now() < until
  }
}

// Keep the host's initial MCP bytes private until the SDK starts reading.
// Observe EOF even if the host exits while waiting for the owner.
export function pendingInput(source, stop) {
  const input = new PassThrough()
  const close = () => {
    if (input.writableEnded) return
    stop.abort()
    input.end()
  }
  source.once('end', close)
  source.once('close', close)
  source.once('error', close)
  source.on('data', chunk => {
    if (stop.signal.aborted) return
    if (input.readableLength + input.writableLength + chunk.length > 1024 * 1024) return close()
    input.write(chunk)
  })
  return input
}

import fs from 'node:fs'
import { verifyReleaseTree } from './vault-attended.mjs'
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'

const launcher = fileURLToPath(new URL('./vault-pair-stdio.mjs', import.meta.url))

test('detached terminal mode refuses before opening a card or displaying approval', { skip: process.platform !== 'darwin' }, () => {
  const child = spawnSync(process.execPath, [launcher, '/nonexistent/synthetic-only'], {
    detached: true, stdio: 'pipe', input: 'APPROVED\n', env: {}, encoding: 'utf8', timeout: 5000,
  })
  assert.equal(child.status, 1)
  assert.equal(child.stdout, '')
  assert.equal(child.stderr, 'Controlling terminal required. No approval started.\n')
})

import { createHash } from 'node:crypto'
import { PassThrough } from 'node:stream'
import { EventEmitter } from 'node:events'
import { checkCodeSignature, exchange, helperOptions, nativeConfirmation, pendingInput, verifyInstallation, verifySignature } from './vault-attended.mjs'

const display = 'Reader DID: synthetic\nVault skey: one\nJKT: ' + 'aaaa '.repeat(10) + 'aaa'
const digest = text => createHash('sha256').update(text).digest('hex')
function reply({ nonce, display }, overrides = {}) {
  const body = Buffer.from(JSON.stringify({ decision: 'approve', digest: digest(display), nonce, ...overrides }))
  const size = Buffer.alloc(4)
  size.writeUInt32BE(body.length)
  return Buffer.concat([size, body])
}

// Only this test module can simulate the child. No production test-mode switch.
function simulated(text = display, signal = new AbortController().signal) {
  const child = new EventEmitter()
  child.stdin = new PassThrough()
  child.stdout = new PassThrough()
  child.kill = () => { child.killed = true }
  const result = exchange(child, text, signal)
  const bytes = child.stdin.read()
  if (bytes) assert.equal(bytes.readUInt32BE(0), bytes.length - 4)
  const request = bytes && JSON.parse(bytes.subarray(4))
  async function finish(data, code = 0) {
    child.stdout.end(data)
    await new Promise(resolve => setImmediate(resolve))
    child.emit('close', code, null)
    return result
  }
  return { result, child, bytes, request, finish }
}

test('missing pins, wrong path, untrusted signature and whole-vault policy refuse', () => {
  assert.throws(verifyInstallation)
  assert.throws(() => verifySignature('/tmp/other', '0'.repeat(40)))
  if (process.platform === 'darwin') {
    // The fixture JS file is not a signed Mach-O. No installed helper is consulted.
    assert.throws(() => checkCodeSignature(fileURLToPath(import.meta.url), '0'.repeat(40)), e => e.status !== 0 && Number.isInteger(e.status))
  }
  assert.throws(() => nativeConfirmation({ pages: 'whole' }, new AbortController().signal))
})

test('native launch refuses without pins and cannot fall back to a terminal', { skip: process.platform !== 'darwin' }, () => {
  const child = spawnSync(process.execPath, [launcher, '--native', '/nonexistent/synthetic-only'], {
    detached: true, stdio: 'pipe', input: 'APPROVED\n', env: { TEST_MODE: 'approve' }, encoding: 'utf8', timeout: 5000,
  })
  assert.equal(child.status, 1)
  assert.equal(child.stdout, '')
  assert.match(child.stderr, /^Vault session stopped\./)
})

test('one bounded, exact reply and fresh nonce per prompt', async () => {
  const a = simulated()
  assert.deepEqual(Object.keys(a.request), ['nonce', 'display'])
  assert.match(a.request.nonce, /^[a-f0-9]{64}$/)
  assert.equal(a.request.display, display)
  const response = reply(a.request)
  a.child.stdout.write(response.subarray(0, 3))
  assert.equal(await a.finish(response.subarray(3)), true)
  const b = simulated()
  assert.notEqual(a.request.nonce, b.request.nonce)
  assert.equal(await b.finish(response), false)
})

test('parallel prompts cannot exchange replies or substitute a vault or fingerprint', async () => {
  const a = simulated()
  const b = simulated(display.replace('one', 'two'))
  assert.deepEqual(await Promise.all([a.finish(reply(b.request)), b.finish(reply(a.request))]), [false, false])
  for (const changed of [display.replace('one', 'two'), display.replace('aaaa', 'Aaaa')]) {
    const c = simulated()
    assert.equal(await c.finish(reply({ ...c.request, display: changed })), false)
  }
})

test('cancel, wrong nonce or digest, truncated, duplicate, oversized, crashed and empty replies fail closed', async () => {
  for (const output of [
    r => reply(r, { decision: 'cancel' }), r => reply(r, { nonce: 'wrong' }), r => reply(r, { digest: 'wrong' }),
    r => reply(r).subarray(0, -1), r => Buffer.concat([reply(r), reply(r)]),
    () => Buffer.alloc(261), () => Buffer.from('APPROVED'), () => Buffer.alloc(0),
  ]) {
    const prompt = simulated()
    assert.equal(await prompt.finish(output(prompt.request)), false)
  }
  const crashed = simulated()
  assert.equal(await crashed.finish(reply(crashed.request), 1), false)
  const large = simulated('x'.repeat(16385))
  assert.equal(await large.result, false)
  assert.equal(large.bytes, null)
})

test('deadline, cancellation, blocked helper and MCP pipe EOF stop the helper', async t => {
  const card = { pages: ['only'], expires: Math.floor(Date.now() / 1000) + 600 }
  const confirm = nativeConfirmation(card, new AbortController().signal)
  const original = Date.now()
  t.mock.method(Date, 'now', () => original + 300001)
  assert.equal(await confirm(display), false)
  const timer = setTimeout(() => {}, 1000)
  t.after(() => clearTimeout(timer))
  const timed = simulated(display, AbortSignal.timeout(10))
  assert.equal(await timed.result, false)
  assert.equal(timed.child.killed, true)
  const shutdown = new AbortController()
  const pipe = new PassThrough()
  const buffered = pendingInput(pipe, shutdown)
  const pending = simulated(display, shutdown.signal)
  pipe.end('APPROVED\n')
  assert.equal(await pending.result, false)
  assert.equal(pending.child.killed, true)
  assert.equal(buffered.read().toString(), 'APPROVED\n')
})

test('real child pipes isolate environment, helper traffic and MCP stdout', () => {
  const options = helperOptions()
  assert.deepEqual(options, { stdio: ['pipe', 'pipe', 'ignore'], cwd: '/', env: {} })
  const fake = `
    const crypto = require('node:crypto')
    if (process.env.PATH || process.env.NODE_OPTIONS || process.env.DYLD_INSERT_LIBRARIES) process.exit(1)
    const chunks = []
    process.stdin.on('data', chunk => chunks.push(chunk))
    process.stdin.on('end', () => {
      const { nonce, display } = JSON.parse(Buffer.concat(chunks).subarray(4))
      const digest = crypto.createHash('sha256').update(display).digest('hex')
      const body = Buffer.from(JSON.stringify({ decision: 'approve', digest, nonce }))
      const size = Buffer.alloc(4)
      size.writeUInt32BE(body.length)
      process.stdout.write(Buffer.concat([size, body]))
    })
  `
  const host = spawnSync(process.execPath, ['--input-type=module', '-e', `
    import { spawn } from 'node:child_process'
    import { exchange, helperOptions } from '${new URL('./vault-attended.mjs', import.meta.url)}'
    process.env.NODE_OPTIONS = 'forbidden'
    process.env.DYLD_INSERT_LIBRARIES = 'forbidden'
    const child = spawn(process.execPath, ['-e', ${JSON.stringify(fake)}], helperOptions())
    if (!await exchange(child, 'synthetic', AbortSignal.timeout(5000))) process.exit(1)
  `], { timeout: 7000, stdio: 'pipe', encoding: 'utf8' })
  assert.equal(host.status, 0)
  assert.equal(host.stdout, '')
  assert.equal(host.stderr, '')
})

test('release preflight inspects nested, hidden and dependency entries without following links', t => {
  const root = '/release'
  const tree = new Map([
    ['/', []], [root, ['.hidden', 'tools']], ['/release/tools', ['node_modules']],
    ['/release/tools/node_modules', ['sdk']], ['/release/tools/node_modules/sdk', ['index.js']],
  ])
  const dependency = '/release/tools/node_modules/sdk/index.js'
  let damaged, fault
  t.mock.method(fs, 'realpathSync', path => path)
  t.mock.method(fs, 'readdirSync', path => tree.get(path))
  t.mock.method(fs, 'lstatSync', path => {
    const bad = path === damaged
    return {
      uid: bad && fault === 'owner' ? 501 : 0,
      mode: bad && fault === 'mode' ? 0o775 : 0o755,
      nlink: bad && fault === 'hardlink' ? 2 : 1,
      isDirectory: () => tree.has(path),
      isFile: () => !tree.has(path) && !(bad && fault === 'symlink'),
    }
  })
  t.mock.method(fs, 'accessSync', (path, mode) => {
    assert.equal(mode, fs.constants.W_OK)
    if (path === damaged && fault === 'acl') return
    throw Object.assign(Error(), { code: 'EACCES' })
  })
  verifyReleaseTree(root)
  for (damaged of ['/', root, '/release/.hidden', '/release/tools/node_modules', dependency]) {
    for (fault of ['owner', 'mode', 'acl']) assert.throws(() => verifyReleaseTree(root))
  }
  for (fault of ['symlink', 'hardlink']) assert.throws(() => verifyReleaseTree(root))
})

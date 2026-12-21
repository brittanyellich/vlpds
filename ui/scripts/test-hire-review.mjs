import assert from 'node:assert/strict'
import { chromium } from 'playwright'
import { createServer } from 'vite'

process.env.VLPDS_MOCK = '1'
const server = await createServer({ server: { host: '127.0.0.1', port: 0 } })
await server.listen()
const address = server.httpServer.address()
const origin = `http://127.0.0.1:${address.port}`
let browser
try {
  browser = await chromium.launch({ headless: true, args: ['--disable-background-networking', '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1'] })
  const page = await browser.newPage({ viewport: { width: 375, height: 812 } })
  await page.context().route('**/*', route => new URL(route.request().url()).origin === origin
    ? route.continue() : route.abort())
  page.setDefaultTimeout(4000)
  const log = []
  const writes = []
  page.on('request', request => { if (request.method() !== 'GET') writes.push(request.method()) })
  const errors = []
  page.on('pageerror', error => errors.push(error.message))
  page.on('console', msg => { if (/same key/.test(msg.text())) errors.push(msg.text()) })
  const op = { operationId: 'lost123', handle: 'researcher.example', status: 'pending' }
  let otherOperations = []
  let status = op
  let unknown = false
  let available = false
  await page.addInitScript(() => {
    if (!sessionStorage.getItem('vlpds.session')) {
      sessionStorage.setItem('vlpds.session', JSON.stringify({ did: 'did:plc:alice', handle: 'alice.example', accessJwt: 'alice' }))
      sessionStorage.setItem('vlpds.agent.provision.did:plc:alice', JSON.stringify({ operationId: 'lost123', handle: 'researcher.example' }))
    }
  })
  await page.route(origin + '/xrpc/**', route => {
    const request = route.request()
    const url = new URL(request.url())
    const user = request.headers().authorization?.split(' ')[1]
    const method = url.pathname.split('.').pop()
    log.push([request.method(), method, user, url.search])
    const responses = {
      describeServer: {},
      getSession: { did: 'did:plc:' + user, handle: user + '.example', active: true },
      listUnfinishedProvisioning: { operations: user === 'alice' ? [op] : otherOperations },
      getProvisioningQuota: unknown ? {} : available ? { limit: 1, occupied: 0, remaining: 1,
        states: { pending: 0, ready: 0, reserved: 0, needsReconciliation: 0 } } : { limit: 1, occupied: 1, remaining: 0,
        states: { pending: 1, ready: 0, reserved: 0, needsReconciliation: 0 } },
      getProvisioningStatus: status,
    }
    if (!(method in responses)) return route.abort()
    return route.fulfill({ json: responses[method] })
  })
  const url = origin + '/account/agents/new?owner=alice.example&handle=researcher.example'
  await page.goto(url)
  const see = text => page.getByText(text, { exact: false }).first().waitFor()
  await see('No provisioning slots remain')
  await see('PDS account — researcher.example · pending')
  assert.equal(await page.locator('input[type=password],form').count(), 0)
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true)
  await page.getByLabel('Role').fill('Exploration')
  for (const title of ['Research', 'Planning']) {
    await page.getByText('Add vault').click()
    await page.getByLabel('Vault name').last().fill(title)
    await page.getByLabel('Vault ID').last().fill(title + '-1')
    await page.getByLabel('Current DIDs').last().fill('did:plc:alice')
  }
  await see('Needs its own approval (2 of 2)')
  assert.equal(await page.locator('article').count(), 2)
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true)
  await page.getByLabel('Vault ID').last().fill('Research-1')
  assert.equal(await page.locator('article').count(), 0)
  await page.getByLabel('Vault ID').last().fill('Planning-1')
  unknown = true
  await page.getByText('Refresh recovery and capacity').click()
  await see('Capacity is unknown')
  assert.equal(await page.getByText('Continue to separate signup').count(), 0)
  status = { ...op, status: 'ready', did: 'did:plc:' + 'a'.repeat(24) }
  await page.getByRole('button', { name: 'Check status' }).click()
  await see('PDS account — researcher.example · ready')
  assert.equal(await page.getByText(/Unknown until verified/).count(), 3)
  const ready = status
  for (const invalid of [
    { ...ready, operationId: 'other' },
    { ...ready, handle: 'different.example' },
    { ...ready, did: 'did:plc:short' },
    { ...ready, did: undefined },
    { ...ready, status: 'unexpected' },
  ]) {
    status = invalid
    await page.getByRole('button', { name: 'Check status' }).click()
    await see('Check the owner and operation ID')
    assert.doesNotMatch(await page.locator('main').innerText(), /did:plc:aaaa|did:plc:short|different\.example/)
    // Restore a verified result so each invalid response must clear it again.
    status = ready
    await page.getByRole('button', { name: 'Check status' }).click()
    await see('PDS account — researcher.example · ready')
  }
  for (const kind of ['manual', 'reused']) {
    await page.locator('select').selectOption(kind)
    await page.getByLabel(/Coworker DID|Agent DID/).fill('did:plc:existing')
    await see('did:plc:existing')
    assert.equal(await page.locator('main a[href*="agents/signup"]').count(), 0)
    assert.doesNotMatch(await page.locator('.hire-preview').innerText(), /Sign up|Capacity is unknown/)
  }
  await page.evaluate(() => sessionStorage.removeItem('vlpds.agent.provision.did:plc:alice'))
  status = op
  await page.reload()
  await page.getByLabel('Operation ID').fill('lost123')
  await page.getByText('Resume checklist').click()
  await see('PDS account — researcher.example · pending')
  await page.getByText('Review operation').click()
  await see('PDS account — researcher.example · pending')
  await page.evaluate(() => sessionStorage.setItem('vlpds.session', JSON.stringify({ did: 'did:plc:bob', handle: 'bob.example', accessJwt: 'bob' })))
  await page.reload()
  await see('Sign in with the active owner')
  await page.goto(origin + '/account/agents/new')
  await see('No unfinished signups')
  assert.doesNotMatch(await page.locator('main').innerText(), /lost123|researcher.example/)
  unknown = false
  available = true
  await page.getByText('Refresh recovery and capacity').click()
  const link = page.getByText('Continue to separate signup')
  const handle = page.getByLabel('Proposed handle')
  const expectSignup = async (name, extra = {}) => {
    await link.waitFor()
    const destination = new URL(await link.getAttribute('href'), origin)
    assert.equal(destination.origin + destination.pathname, origin + '/account/agents/signup')
    assert.deepEqual([...destination.searchParams.entries()], Object.entries({ owner: 'did:plc:bob', handle: name, ...extra }))
  }
  await handle.fill('fresh.example')
  await expectSignup('fresh.example')
  // Spare capacity cannot turn a partial or ambiguous recovery list into an empty one.
  const earlier = { operationId: 'prior123', handle: 'prior.example', status: 'reserved' }
  for (otherOperations of [null, [earlier, null], [earlier, { ...earlier, handle: 'other.example' }]]) {
    await page.getByText('Refresh recovery and capacity').click()
    await see('Recovery unavailable. Pause new signups.')
    assert.equal(await link.count(), 0)
    assert.equal(await page.getByText('Review operation').count(), 0)
    otherOperations = []
    await page.getByText('Refresh recovery and capacity').click()
    await see('No unfinished signups')
    await expectSignup('fresh.example')
  }
  const callback = { returnPort: '19437', state: 'a'.repeat(64) }
  const oldLink = origin + '/account/agents/new?' + new URLSearchParams({
    owner: 'bob.example', handle: 'linked.example', ...callback, ignored: 'discard',
  })
  await page.goto(oldLink)
  await expectSignup('linked.example', callback)
  await handle.fill('edited.example')
  await expectSignup('edited.example')
  await handle.fill('linked.example')
  await expectSignup('linked.example')
  await page.goto(oldLink)
  await page.getByLabel('Role').fill('Research')
  await expectSignup('linked.example')
  await page.goto(oldLink)
  await page.getByText('Add vault').click()
  await page.getByLabel('Vault name').fill('Unshared')
  const vaultId = page.getByLabel('Vault ID')
  await vaultId.fill('solo')
  const empty = page.getByLabel('I confirmed vault 1 has no current members')
  const members = page.getByLabel('Current DIDs')
  assert.equal(await link.count(), 0)
  await empty.check()
  await see('Needs its own approval')
  await expectSignup('linked.example')
  await vaultId.fill('different')
  assert.equal(await empty.isChecked(), false)
  assert.equal(await link.count(), 0)
  await empty.check()
  await members.fill('alice.example,')
  assert.equal(await link.count(), 0)
  await members.fill('')
  assert.equal(await empty.isChecked(), false)
  assert.equal(await link.count(), 0)
  await page.getByText('Remove vault 1').click()
  await expectSignup('linked.example')
  for (const kind of ['manual', 'reused']) {
    await page.locator('select').selectOption(kind)
    await page.getByLabel(/Coworker DID|Agent DID/).fill('did:plc:existing')
    await see(kind === 'manual' ? 'Ask the coworker' : 'Verify the existing agent')
    assert.equal(await link.count(), 0)
  }
  await page.locator('select').selectOption('new')
  await handle.fill('linked.example')
  await expectSignup('linked.example')
  assert.deepEqual(writes, [])
  assert.ok(log.every(([verb, method]) => verb === 'GET' && ['getSession', 'describeServer', 'listUnfinishedProvisioning',
    'getProvisioningQuota', 'getProvisioningStatus'].includes(method)), JSON.stringify(log))
  assert.ok(log.filter(([, method]) => method === 'getProvisioningStatus').every(([, , user, query]) =>
    user === 'alice' && query === '?operationId=lost123'))
  assert.deepEqual(errors, [])
  console.log('Read-only owner review passed with mocked recovery, quota and checklist.')
} finally {
  await browser?.close()
  await server.close()
}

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
  browser = await chromium.launch()
  const page = await browser.newPage()
  const owner = (name) => ({ did: `did:plc:${name}`, handle: `${name}.example.com`, accessJwt: name, refreshJwt: name })
  const alice = owner('alice')
  const bob = owner('bob')
  const agentDid = 'did:plc:aaaaaaaaaaaaaaaaaaaaaaaa'
  let operation
  let status = 'pending'
  let stale = false
  let posts = 0
  const requested = []
  const legacyId = '00000000-0000-4000-8000-000000000000'
  await page.addInitScript(({ session, legacyId }) => {
    if (!sessionStorage.getItem('vlpds.session')) {
      sessionStorage.setItem('vlpds.session', JSON.stringify(session))
      sessionStorage.setItem('vlpds.agent.provision.did:plc:alice', JSON.stringify({ operationId: legacyId, handle: 'agent.example.com' }))
    }
  }, { session: alice, legacyId })
  await page.route('**/xrpc/com.atproto.server.describeServer', (route) =>
    route.fulfill({ json: { inviteCodeRequired: true } }))
  await page.route('**/xrpc/com.atproto.server.getSession', (route) => {
    const account = route.request().headers().authorization === 'Bearer alice' ? alice : bob
    return route.fulfill({ json: { did: account.did, handle: account.handle, active: true } })
  })
  await page.route('**/xrpc/vlpds.agent.provision', (route) => {
    posts++
    const { operationId, handle, ...signup } = route.request().postDataJSON()
    assert.equal(route.request().headers().authorization, 'Bearer alice')
    assert.match(operationId, /^[A-Za-z0-9]{1,64}$/)
    assert.deepEqual(signup, {
      email: 'disposable@example.com',
      password: 'synthetic agent password',
    })
    operation = { operationId, handle }
    // The reservation exists, but the caller never sees its POST response.
    return route.abort('connectionreset')
  })
  await page.route('**/xrpc/vlpds.agent.getProvisioningStatus?**', (route) => {
    if (status === 'missing') {
      return route.fulfill({ status: 400, json: { error: 'AgentReservationNotFound', message: 'No reservation' } })
    }
    requested.push(new URL(route.request().url()).searchParams.get('operationId'))
    assert.equal(route.request().headers().authorization, 'Bearer alice')
    return route.fulfill({ json: { ...operation, ...(stale && { operationId: 'unrelated' }), status, ...(status === 'ready' && { did: agentDid }) } })
  })

  await page.route('**/xrpc/vlpds.agent.listUnfinishedProvisioning', route =>
    route.fulfill({ json: { operations: [] } }))
  await page.route('**/xrpc/vlpds.agent.getProvisioningQuota', route =>
    route.fulfill({ json: { limit: 1, occupied: 0, remaining: 1,
      states: { reserved: 0, pending: 0, ready: 0, needsReconciliation: 0 } } }))
  const handoff = origin + '/account/agents/signup?handle=agent.example.com&owner=alice.example.com'
  const legacy = handoff.replace('/agents/signup', '/agents/new')
  await page.goto(legacy + '&ignored=discard')
  const proceed = page.getByText('Continue to separate signup')
  await proceed.waitFor()
  assert.equal(await page.locator('form').count(), 0)
  assert.equal(posts, 0)
  await proceed.click()
  assert.equal(new URL(page.url()).searchParams.has('ignored'), false)
  const handleField = page.getByLabel('Agent handle')
  await handleField.waitFor()
  assert.equal(await handleField.inputValue(), 'agent.example.com')
  await page.getByLabel('Agent email').fill('disposable@example.com')
  const password = page.getByLabel('Agent password')
  assert.equal(await password.getAttribute('type'), 'password')
  assert.equal(await password.getAttribute('autocomplete'), 'new-password')
  assert.equal(await page.getByLabel(/invite code/i).count(), 0)
  await password.fill('synthetic agent password')
  await page.getByRole('button', { name: 'Create agent', exact: true }).click()
  await page.getByText('Signup is pending. Check status to resume.').waitFor()
  const persisted = await page.evaluate(() => ({
    session: JSON.stringify(sessionStorage),
    local: JSON.stringify(localStorage),
    operation: JSON.parse(sessionStorage.getItem('vlpds.agent.provision.did:plc:alice')),
  }))
  assert.deepEqual(persisted.operation, operation)
  for (const value of ['disposable@example.com', 'synthetic agent password']) {
    assert.ok(!decodeURIComponent(page.url()).includes(value))
    assert.ok(!persisted.session.includes(value) && !persisted.local.includes(value))
  }
  assert.equal(await page.getByRole('button', { name: 'Retry signup' }).count(), 0)

  const other = handoff.replace('agent.example.com', 'second.example.com')
  status = 'reserved'
  await page.goto(other)
  await page.getByText('The operation is reserved.', { exact: false }).waitFor()
  await page.getByText('This link requests second.example.com', { exact: false }).waitFor()
  assert.equal(await page.getByLabel('Agent password').count(), 0)
  assert.equal(await page.getByRole('button', { name: /Start signup/ }).count(), 0)
  assert.equal(posts, 1)
  await page.goto(handoff)
  await page.getByRole('button', { name: 'Retry signup' }).waitFor()
  status = 'needsReconciliation'
  await page.getByRole('button', { name: 'Check status' }).click()
  await page.getByText('Signup needs reconciliation.', { exact: false }).waitFor()
  assert.equal(await page.getByRole('button', { name: 'Retry signup' }).count(), 0)
  status = 'ready'
  await page.reload()
  await page.getByText('Agent account ready.').waitFor()
  await page.getByText(agentDid, { exact: true }).waitFor()
  assert.equal(posts, 1)
  assert.ok(requested.length >= 3)
  assert.ok(requested.every((id) => id === operation.operationId))
  const returnState = 'a'.repeat(64)
  await page.route('http://127.0.0.1:19437/provisioned?**', (route) => route.fulfill({ body: 'Returned to setup' }))
  stale = true
  await page.goto(handoff + '&returnPort=19437&state=' + returnState)
  await page.getByText(/Could not check provisioning status/).waitFor()
  assert.equal(await page.getByText(agentDid, { exact: true }).count(), 0)
  stale = false
  await page.goto(legacy + '&returnPort=19437&state=' + returnState)
  await page.getByText('Open saved signup').click()
  await page.waitForURL('http://127.0.0.1:19437/provisioned?**')
  const returned = new URL(page.url())
  assert.deepEqual(Object.fromEntries(returned.searchParams), { state: returnState, agent: agentDid, owner: alice.did })
  assert.equal(posts, 1)
  await page.goto(handoff)
  await page.getByText('Agent account ready.').waitFor()
  await page.goto(other + '&returnPort=19437&state=' + returnState)
  await page.getByText('Agent account ready.').waitFor()
  assert.equal(await page.getByText('Continue to owner linking').count(), 0)
  await page.getByRole('button', { name: 'Start signup for second.example.com' }).click()
  assert.equal(await handleField.inputValue(), 'second.example.com')
  assert.equal(await page.getByText(agentDid, { exact: true }).count(), 0)
  assert.equal(posts, 1)
  status = 'missing'
  await page.evaluate((saved) => sessionStorage.setItem('vlpds.agent.provision.did:plc:alice', JSON.stringify(saved)), operation)
  await page.goto(other)
  await page.getByText('No reservation was found.', { exact: false }).waitFor()
  assert.equal(await page.getByLabel('Agent password').count(), 0)
  await page.getByRole('button', { name: 'Start signup for second.example.com' }).click()
  assert.equal(await handleField.inputValue(), 'second.example.com')
  assert.equal(posts, 1)
  const aliceChecks = requested.length

  await page.evaluate((session) => sessionStorage.setItem('vlpds.session', JSON.stringify(session)), bob)
  await page.reload()
  await page.getByText('Sign out and sign in as that owner', { exact: false }).waitFor()
  assert.equal(await page.getByRole('button', { name: 'Create agent', exact: true }).count(), 0)
  await page.goto(origin + '/account')
  await page.getByRole('button', { name: 'Create agent', exact: true }).waitFor()
  assert.equal(await page.getByText(agentDid, { exact: true }).count(), 0)
  assert.equal(requested.length, aliceChecks)
  console.log('Create agent preserves the operation across reload without signup secrets or cross-owner leakage.')
} finally {
  await browser?.close()
  await server.close()
}

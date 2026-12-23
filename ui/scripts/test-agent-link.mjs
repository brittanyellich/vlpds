import assert from 'node:assert/strict'
import { chromium } from 'playwright'
import { createServer } from 'vite'

process.env.VLPDS_MOCK = '1'
const server = await createServer({ server: { host: '127.0.0.1', port: 0 } })
await server.listen()
const origin = `http://127.0.0.1:${server.httpServer.address().port}`
let browser
try {
  browser = await chromium.launch()
  const page = await browser.newPage()
  const owner = { did: `did:plc:${'a'.repeat(24)}`, handle: 'alice.example.com', accessJwt: 'alice', refreshJwt: 'alice' }
  const agentDid = `did:plc:${'b'.repeat(24)}`
  const declaration = `https://ident.link/agent-of/${owner.did}`
  let status
  let visible = false
  let endorsed = false
  let endorsements = 0
  const signups = []
  await page.addInitScript(session => {
    if (!sessionStorage.getItem('vlpds.session')) sessionStorage.setItem('vlpds.session', JSON.stringify(session))
  }, owner)
  const json = (method, handler) => page.route(url => url.pathname === `/xrpc/${method}`, async route => {
    const body = route.request().method() === 'POST' ? route.request().postDataJSON() : undefined
    const response = await handler(body, new URL(route.request().url()).searchParams)
    return response === 'lost' ? route.abort('connectionreset') : route.fulfill(response)
  })
  const missing = error => ({ status: 400, json: { error, message: error } })
  await json('com.atproto.server.getSession', () => ({ json: { did: owner.did, handle: owner.handle, active: true } }))
  await json('vlpds.agent.listUnfinishedProvisioning', () => ({ json: { operations: [] } }))
  await json('vlpds.agent.provision', body => {
    signups.push(body)
    return { json: { operationId: body.operationId, handle: body.handle, status, ...(status === 'ready' && { did: agentDid }) } }
  })
  await json('vlpds.agent.getProvisioningStatus', (_, params) => ({
    json: { operationId: params.get('operationId'), handle: 'agent.example.com', status, ...(status === 'ready' && { did: agentDid }) },
  }))
  await json('vlpds.agent.listAgents', () => ({ json: { agents: endorsed && visible ? [{ did: agentDid, handle: 'agent.example.com' }] : [] } }))
  const identity = did => ({ json: {
    did, handle: 'agent.example.com',
    didDoc: { id: did, alsoKnownAs: ['at://agent.example.com', ...(visible ? [declaration] : [])] },
  } })
  await json('com.atproto.identity.refreshIdentity', body => identity(body.identifier))
  await json('com.atproto.identity.resolveIdentity', (_, params) => identity(params.get('identifier')))
  await json('com.atproto.identity.resolveHandle', () => ({ json: { did: agentDid } }))
  await json('com.atproto.repo.listRecords', () => ({ json: { records: [] } }))
  await json('com.atproto.repo.getRecord', (_, params) => endorsed
    ? { json: { uri: `at://${owner.did}/link.ident.endorsement/${agentDid}`, value: { $type: 'link.ident.endorsement', agent: params.get('rkey') } } }
    : missing('RecordNotFound'))
  await json('com.atproto.repo.createRecord', body => {
    endorsements++
    assert.deepEqual(body, {
      repo: owner.did, collection: 'link.ident.endorsement', rkey: agentDid,
      record: { $type: 'link.ident.endorsement', agent: agentDid }, validate: false,
    })
    endorsed = true
    return 'lost'
  })

  const tick = page.getByLabel('Declare me as this agent’s owner')
  const fill = async () => {
    await page.getByLabel('Agent handle', { exact: true }).fill('agent.example.com')
    await page.getByLabel('Agent email').fill('disposable@example.com')
    await page.getByLabel('Agent password').fill('synthetic agent password')
  }

  // The handoff page never offers the declaration, whatever its URL says.
  await page.goto(`${origin}/account/agents/signup?handle=agent.example.com&owner=${owner.handle}&declare=on&declarePrincipal=${owner.did}`)
  await page.getByLabel('Agent password').waitFor()
  assert.equal(await tick.count(), 0)

  await page.goto(`${origin}/account?declare=on&declarePrincipal=${owner.did}`)
  await tick.waitFor()
  assert.equal(await tick.isChecked(), false)
  const form = page.locator('form', { has: tick })
  assert.ok((await form.innerText()).includes(owner.did))
  assert.ok((await form.innerText()).includes(`@${owner.handle}`))
  await page.getByText('This is public and permanent', { exact: false }).waitFor()

  // The tick covers one submission: a reserved retry starts unticked, and so does a reload.
  status = 'reserved'
  await fill()
  await tick.check()
  await page.getByRole('button', { name: 'Create agent', exact: true }).click()
  const retry = page.getByRole('button', { name: 'Retry signup' })
  await retry.waitFor()
  assert.equal(signups[0].declarePrincipal, owner.did)
  assert.equal(await tick.isChecked(), false)
  assert.ok(!(await page.evaluate(() => JSON.stringify({ ...sessionStorage, ...localStorage }))).includes('declare'))
  const resubmit = async () => {
    await page.getByLabel('Agent email').fill('disposable@example.com')
    await page.getByLabel('Agent password').fill('synthetic agent password')
    await retry.click()
  }
  await tick.check()
  await Promise.all([page.waitForResponse('**/xrpc/vlpds.agent.provision'), resubmit()])
  await retry.waitFor()
  assert.equal(signups[1].declarePrincipal, owner.did)
  assert.equal(await tick.isChecked(), false)
  await page.reload()
  await retry.waitFor()
  assert.equal(await tick.isChecked(), false)

  // Unticked sends no field, and that page keeps the manual instructions.
  status = 'ready'
  await resubmit()
  await page.getByText('Sign in as the agent to complete its declaration', { exact: false }).waitFor()
  assert.equal('declarePrincipal' in signups[2], false)
  assert.equal(signups[2].operationId, signups[0].operationId)

  // After a reload the page doesn't know what was ticked, so it only says what it can't confirm.
  await page.reload()
  await page.getByText('Couldn’t confirm the agent’s declaration yet.', { exact: false }).waitFor()
  assert.equal(await page.getByText('Sign in as the agent to complete', { exact: false }).count(), 0)
  assert.equal(await page.getByRole('button', { name: 'Endorse and link' }).count(), 0)

  // Visible: the exact DID needs its own confirmation. The response is lost; the read back decides.
  visible = true
  await page.getByRole('button', { name: 'Check link' }).click()
  const link = page.getByRole('button', { name: 'Endorse and link' })
  await link.waitFor()
  const confirmForm = page.locator('form', { has: link })
  assert.ok((await confirmForm.innerText()).includes(agentDid))
  assert.equal(await link.isDisabled(), true)
  assert.equal(await page.getByText('Linked.', { exact: false }).count(), 0)
  assert.equal(endorsements, 0)
  await confirmForm.getByRole('checkbox').check()
  await link.click()
  await page.getByText('Linked.', { exact: false }).waitFor()
  assert.equal(endorsements, 1)

  // Endorsed while the server can't verify the pair is not shown as linked.
  visible = false
  await page.reload()
  await page.getByText('You endorse this agent, but the link couldn’t be confirmed yet.').waitFor()
  assert.equal(await page.getByText('Linked.', { exact: false }).count(), 0)
  console.log('Creating a linked agent keeps the declaration opt-in per submission and confirms the exact DID before endorsing.')
} finally {
  await browser?.close()
  await server.close()
}

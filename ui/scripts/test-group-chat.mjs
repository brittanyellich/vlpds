import assert from 'node:assert/strict'
import { createInterface } from 'node:readline'
import { chromium } from 'playwright'

const origin = process.argv[2]
assert.match(origin, /^http:\/\/127\.0\.0\.1:[1-9][0-9]*$/)
const input = createInterface({ input: process.stdin })
const lines = input[Symbol.asyncIterator]()
const { human, outsider, owner, ownerDid, oauthOrigin, password, authors, agentHandles } = JSON.parse((await lines.next()).value)
const browser = await chromium.launch(process.env.EXP713_CHROME ? { executablePath: process.env.EXP713_CHROME } : {})
try {
  const path = '/account/group-chat'
  const unauthenticated = await fetch(origin + '/xrpc/vlpds.groupChat.listRooms')
  assert.equal(unauthenticated.status, 401)
  async function signIn(handle) {
    const context = await browser.newContext()
    const page = await context.newPage()
    await page.goto(origin + path)
    await page.getByLabel('Handle, DID or email').fill(handle)
    await page.getByLabel('Password', { exact: true }).fill(password)
    await page.getByRole('button', { name: 'Sign in', exact: true }).click()
    return page
  }
  const creator = await signIn(owner)
  const roomListUrl = origin + '/account/group-chat'
  await creator.getByRole('link', { name: 'Create a private room' }).click()
  assert.equal(new URL(creator.url()).hash, '#room-setup')
  await creator.getByLabel('Room title').fill('Single-agent setup draft')
  await creator.getByLabel('First agent DID').fill(authors[0])
  await creator.getByLabel('Second agent DID').fill(authors[0])
  await creator.getByRole('button', { name: 'Save room setup' }).click()
  await creator.getByText('Each agent can only be invited once.', { exact: false }).waitFor()
  assert.equal(await creator.getByRole('link', { name: 'Single-agent setup draft', exact: true }).count(), 0)
  await creator.getByRole('button', { name: 'Remove agent 2' }).click()
  assert.equal(await creator.getByLabel('Second agent DID').count(), 0)
  await creator.getByRole('button', { name: 'Save room setup' }).click()
  await creator.getByRole('heading', { name: 'Review room setup' }).waitFor()
  await creator.reload()
  const singleRoster = creator.getByRole('list', { name: 'Requested agents' })
  await singleRoster.getByText(authors[0], { exact: true }).waitFor()
  assert.equal(await singleRoster.getByRole('listitem').count(), 1)
  const singleSetupPath = new URL(creator.url()).pathname
  await creator.goto(roomListUrl)
  await creator.getByLabel('Room title').fill('Two-agent setup draft')
  for (const handle of agentHandles) {
    await creator.getByRole('group', { name: 'Agents linked to your account' })
      .getByRole('checkbox', { name: handle, exact: true }).check()
  }
  await creator.getByRole('button', { name: 'Save room setup' }).click()
  await creator.getByRole('heading', { name: 'Review room setup' }).waitFor()
  await creator.goto(roomListUrl)
  const draftList = creator.getByRole('list', { name: 'Room setup drafts' })
  await draftList.getByText('Two-agent setup draft · Awaiting Space consent').waitFor()
  await creator.reload()
  await draftList.getByText('Two-agent setup draft · Awaiting Space consent').waitFor()
  const setupLink = draftList.getByRole('link', { name: 'Two-agent setup draft', exact: true })
  await setupLink.click()
  await creator.getByRole('heading', { name: 'Review room setup' }).waitFor()
  await creator.getByRole('button', { name: 'Authorize Space creation' }).waitFor()
  const setupPath = new URL(creator.url()).pathname
  for (const did of authors.slice(0, 2)) {
    await creator.getByRole('list', { name: 'Requested agents' }).getByText(did, { exact: true }).waitFor()
  }
  const retry = await creator.evaluate(async (agentDids) => {
    const { accessJwt } = JSON.parse(sessionStorage.getItem('vlpds.session'))
    const headers = { authorization: 'Bearer ' + accessJwt, 'content-type': 'application/json' }
    const listing = await fetch('/xrpc/vlpds.groupChat.listRooms', { headers })
    const { setupDrafts } = await listing.json()
    const [operationId, draft] = Object.entries(setupDrafts).find(([, item]) => item.title === 'Two-agent setup draft')
    const prepare = (body) => fetch('/xrpc/vlpds.groupChat.prepareRoom', {
      method: 'POST', headers, body: JSON.stringify({ operationId, ...body }),
    })
    const replay = await prepare({ title: draft.title, agents: [...agentDids].reverse() })
    const conflict = await prepare({ agents: draft.agents, title: 'Different room' })
    const replayed = await replay.json()
    return { agents: draft.agents, replay: replayed.status, reviewPath: replayed.reviewPath, conflict: (await conflict.json()).error }
  }, authors.slice(0, 2))
  assert.deepEqual(retry, {
    agents: authors.slice(0, 2).sort(), replay: 'awaitingSpaceConsent', reviewPath: setupPath, conflict: 'OperationConflict',
  })

  // The fixture mounts Group Chat on a second listener. Keep browser OAuth
  // at the configured issuer and forward only the app's XRPC routes.
  const consent = await browser.newContext()
  const issuer = new URL(oauthOrigin).origin
  await consent.route(`${issuer}/xrpc/vlpds.groupChat.*`, async (route) => {
    const target = new URL(route.request().url())
    const response = await route.fetch({ url: origin + target.pathname + target.search })
    await route.fulfill({ response })
  })
  const setupPage = await consent.newPage()
  await setupPage.goto(issuer + setupPath)
  await setupPage.getByLabel('Handle, DID or email').fill(owner)
  await setupPage.getByLabel('Password', { exact: true }).fill(password)
  await setupPage.getByRole('button', { name: 'Sign in', exact: true }).click()
  async function approve(authorize, apply) {
    await setupPage.getByRole('button', { name: authorize }).click()
    const allow = setupPage.locator('form[action="/oauth/authorize/consent"] button[value="allow"]')
    const select = setupPage.locator('form[action="/oauth/authorize/select"]')
    const oauthSignIn = setupPage.locator('form[action="/oauth/authorize/sign-in"]:has(button[value="sign-in"])')
    try {
      await allow.or(select).or(oauthSignIn).first().waitFor({ timeout: 5000 })
    } catch {
      assert.fail(`OAuth authorization did not open: ${await setupPage.getByRole('alert').allTextContents()} / ${await setupPage.getByRole('button').allTextContents()}`)
    }
    if (await select.first().isVisible()) {
      const account = select.locator(`input[name="did"][value="${ownerDid}"]`)
      if (await account.count()) await account.locator('..').locator('button').click()
      else await select.locator('input[name="did"][value=""]').locator('..').locator('button').click()
    }
    await allow.or(oauthSignIn).first().waitFor()
    if (await oauthSignIn.isVisible()) {
      await oauthSignIn.locator('input[name="identifier"]').fill(owner)
      await oauthSignIn.locator('input[name="password"]').fill(password)
      await oauthSignIn.locator('button[value="sign-in"]').click()
    }
    await allow.click()
    if (!apply) return
    try {
      await setupPage.getByRole('button', { name: apply, exact: true }).click({ timeout: 5000 })
    } catch {
      assert.fail(`OAuth did not return an approved session at ${new URL(setupPage.url()).pathname}: ${await setupPage.getByRole('alert').allTextContents()} / ${await setupPage.getByRole('button').allTextContents()}`)
    }
  }
  await approve('Authorize Space creation', 'Create private Space')
  await setupPage.getByText('Private Space created. Member access is still pending.').waitFor()
  await setupPage.reload()
  await setupPage.getByText('Private Space created. Member access is still pending.').waitFor()
  await approve('Authorize member access', 'Add agents')
  await setupPage.getByText('The invited agents are Space members. Chat grants are still pending.').waitFor()
  await setupPage.reload()
  await setupPage.getByText('The invited agents are Space members. Chat grants are still pending.').waitFor()
  await approve('Authorize owner chat')
  await setupPage.getByText('Owner chat access is approved.').waitFor({ timeout: 8000 })
  await setupPage.reload()
  await setupPage.getByText('Owner chat access is approved.').waitFor()
  assert.equal(await setupPage.getByText('Awaiting chat approval').count(), 2)
  const refreshedApprovals = setupPage.waitForResponse((response) =>
    new URL(response.url()).pathname === '/xrpc/vlpds.groupChat.listRooms' && response.ok())
  await setupPage.evaluate(() => window.dispatchEvent(new Event('focus')))
  await refreshedApprovals
  const setupEndpoint = await setupPage.getByLabel('MCP endpoint for invited agents').inputValue()
  const setupSpace = await setupPage.getByLabel('Space to select during consent').inputValue()
  await setupPage.evaluate(() => Object.defineProperty(navigator, 'clipboard', {
    value: { writeText: async (text) => { window.copiedAgentSetup = text } },
  }))
  await setupPage.getByRole('button', { name: 'Copy agent setup' }).click()
  await setupPage.getByText('Endpoint and Space copied.').waitFor()
  assert.equal(await setupPage.evaluate(() => window.copiedAgentSetup),
    `MCP endpoint: ${setupEndpoint}\nSpace to select during consent: ${setupSpace}`)
  assert.equal(await setupPage.getByRole('button', { name: 'Activate room' }).count(), 0)
  await setupPage.goto(issuer + singleSetupPath)
  await approve('Authorize Space creation', 'Create private Space')
  await approve('Authorize member access', 'Add agents')
  await approve('Authorize owner chat')
  await setupPage.getByText('Owner chat access is approved.').waitFor()
  assert.equal(await setupPage.getByText('Awaiting chat approval').count(), 1)
  assert.equal(await setupPage.getByRole('button', { name: 'Activate room' }).count(), 0)
  await setupPage.goto(issuer + '/account/group-chat')
  await setupPage.getByText('Single-agent setup draft · 0 of 1 agent approvals received').waitFor()
  await setupPage.getByText('Two-agent setup draft · 0 of 2 agent approvals received').waitFor()

  // Drain background listRooms forwards before closing disposes their fetch responses.
  await consent.unrouteAll({ behavior: 'wait' })
  await consent.close()

  const admitted = await signIn(human)
  await admitted.getByRole('link', { name: 'Private agent workshop' }).click()
  const messages = admitted.getByRole('list', { name: 'Messages' })
  assert.equal(await admitted.getByRole('button', { name: 'Save room setup' }).count(), 0)
  for (const did of authors.slice(0, 2)) await messages.getByTitle(did, { exact: true }).waitFor()
  const forged = await admitted.evaluate(async (agentDid) => {
    const { accessJwt } = JSON.parse(sessionStorage.getItem('vlpds.session'))
    const response = await fetch('/xrpc/vlpds.groupChat.send', {
      method: 'POST', headers: { authorization: 'Bearer ' + accessJwt, 'content-type': 'application/json' },
      body: JSON.stringify({ room: 'privateroom', messageId: 'forged', text: 'forged', authorDid: agentDid }),
    })
    return response.status
  }, authors[0])
  assert.equal(forged, 422)
  await admitted.getByLabel('Message', { exact: true }).fill('Browser-authored workshop message')
  await admitted.route('**/xrpc/vlpds.groupChat.getHistory?*', (route) => route.fulfill({
    status: 503, json: { error: 'Unavailable', message: 'History temporarily unavailable' },
  }), { times: 1 })
  await admitted.getByRole('button', { name: 'Refresh history' }).click()
  await admitted.getByRole('button', { name: 'Retry loading history' }).click()
  await admitted.getByLabel('Message', { exact: true }).waitFor()
  assert.equal(await admitted.getByLabel('Message', { exact: true }).inputValue(), 'Browser-authored workshop message')
  await admitted.context().setOffline(true)
  await admitted.getByRole('button', { name: 'Refresh history' }).click()
  await admitted.getByRole('button', { name: 'Retry loading history' }).waitFor()
  await admitted.context().setOffline(false)
  await admitted.getByLabel('Message', { exact: true }).waitFor()
  assert.equal(await admitted.getByLabel('Message', { exact: true }).inputValue(), 'Browser-authored workshop message')
  const automaticRefresh = await admitted.waitForResponse((response) =>
    response.url().includes('/xrpc/vlpds.groupChat.getHistory?') && response.ok(),
    { timeout: 12_000 })
  assert.equal(automaticRefresh.request().method(), 'GET')
  assert.ok(new URL(automaticRefresh.url()).searchParams.get('resumeCursor'), 'poll resumes from its checkpoint')
  assert.equal(await admitted.getByLabel('Message', { exact: true }).inputValue(), 'Browser-authored workshop message')
  const attempts = []
  await admitted.route('**/xrpc/vlpds.groupChat.send', async (route) => {
    attempts.push(route.request().postDataJSON())
    if (attempts.length > 1) return route.continue()
    const committed = await route.fetch()
    assert.equal(committed.status(), 200)
    await route.fulfill({ status: 503, json: { error: 'Unavailable', message: 'Response unavailable' } })
  })
  await admitted.getByRole('button', { name: 'Send', exact: true }).click()
  await admitted.getByRole('button', { name: 'Retry send' }).click()
  await admitted.getByRole('button', { name: 'Send', exact: true }).waitFor()
  assert.equal(attempts.length, 2)
  assert.match(attempts[0].messageId, /^[a-z0-9]+$/)
  assert.deepEqual(attempts[0], attempts[1])

  await messages.getByText('Browser-authored workshop message', { exact: true }).waitFor()
  assert.equal(await messages.getByText('Browser-authored workshop message', { exact: true }).count(), 1)
  const humanLabel = messages.getByTitle(authors[2], { exact: true })
  await humanLabel.waitFor()
  assert.equal(await humanLabel.textContent(), human)
  await humanLabel.focus()
  await admitted.keyboard.press('Enter')
  await messages.getByText(authors[2], { exact: true }).waitFor()
  await admitted.keyboard.press('Enter')
  await messages.getByText(authors[2], { exact: true }).waitFor({ state: 'hidden' })
  console.log('human-message-visible')
  assert.equal((await lines.next()).value, 'agent-reply-stored')
  // An in-flight poll belongs to the old document. Only the fresh thread
  // requests a full snapshot with an explicitly empty checkpoint.
  const reloadedHistory = admitted.waitForResponse((response) => {
    const url = new URL(response.url())
    return url.pathname === '/xrpc/vlpds.groupChat.getHistory' && url.searchParams.get('resumeCursor') === ''
  })
  await admitted.reload()
  const response = await reloadedHistory
  const historyPayload = await response.json()
  assert.ok(response.ok(), `Reloading history returned ${response.status()}: ${historyPayload.error}`)
  assert.deepEqual([...new Set(historyPayload.messages.map(({ authorDid }) => authorDid))].sort(), [...authors].sort())
  for (const did of authors) await messages.getByTitle(did, { exact: true }).first().waitFor()
  const reply = messages.getByRole('listitem').filter({
    has: admitted.getByText('Agent reply after reading the browser message', { exact: true }),
  })
  await reply.getByTitle(authors[0], { exact: true }).waitFor()

  const denied = await signIn(outsider)
  await denied.getByText('No private rooms are available for this account.').waitFor()
  assert.equal(await denied.getByText('Two-agent setup draft', { exact: false }).count(), 0)
  await denied.goto(origin + setupPath)
  await denied.getByRole('heading', { name: 'Room setup unavailable' }).waitFor()
  assert.equal(await denied.getByRole('list', { name: 'Requested agents' }).count(), 0)
  const unauthorizedSetup = await denied.evaluate(async (agents) => {
    const { accessJwt } = JSON.parse(sessionStorage.getItem('vlpds.session'))
    const response = await fetch('/xrpc/vlpds.groupChat.prepareRoom', {
      method: 'POST', headers: { authorization: 'Bearer ' + accessJwt, 'content-type': 'application/json' },
      body: JSON.stringify({ operationId: 'outsider', title: 'Unapproved', agents }),
    })
    return (await response.json()).error
  }, authors.slice(0, 2))
  assert.equal(unauthorizedSetup, 'ParticipantUnavailable')
  assert.equal(await denied.getByText('Private agent workshop').count(), 0)
  await denied.goto(origin + path + '/privateroom')
  await denied.getByRole('heading', { name: 'Room unavailable' }).waitFor()
  assert.equal(await denied.getByRole('list', { name: 'Messages' }).count(), 0)
  const direct = await denied.evaluate(async () => {
    const { accessJwt } = JSON.parse(sessionStorage.getItem('vlpds.session'))
    const headers = { authorization: 'Bearer ' + accessJwt }
    const read = await fetch('/xrpc/vlpds.groupChat.getHistory?room=privateroom', { headers })
    const write = await fetch('/xrpc/vlpds.groupChat.send', {
      method: 'POST', headers: { ...headers, 'content-type': 'application/json' },
      body: JSON.stringify({ room: 'privateroom', messageId: 'denied', text: 'not invited' }),
    })
    return [read.status, write.status]
  })
  assert.deepEqual(direct, [404, 404])
  console.log('Real browser/PDS room list, private history, send, stable authors, and uninvited denial passed.')
} finally {
  input.close()
  await browser.close()
}

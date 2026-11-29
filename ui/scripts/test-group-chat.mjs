import assert from 'node:assert/strict'
import { chromium } from 'playwright'

const origin = process.argv[2]
assert.match(origin, /^http:\/\/127\.0\.0\.1:[1-9][0-9]*$/)
let input = ''
for await (const part of process.stdin) input += part
const { human, outsider, password, authors } = JSON.parse(input)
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
  const admitted = await signIn(human)
  await admitted.getByRole('link', { name: 'Private agent workshop' }).click()
  const messages = admitted.getByRole('list', { name: 'Messages' })
  for (const did of authors.slice(0, 2)) await messages.getByText(did, { exact: true }).waitFor()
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
  await admitted.getByRole('button', { name: 'Send', exact: true }).click()
  await messages.getByText('Browser-authored workshop message', { exact: true }).waitFor()
  await messages.getByText(authors[2], { exact: true }).waitFor()
  await admitted.reload()
  for (const did of authors) await messages.getByText(did, { exact: true }).waitFor()

  const denied = await signIn(outsider)
  await denied.getByText('No private rooms are available for this account.').waitFor()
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
  await browser.close()
}

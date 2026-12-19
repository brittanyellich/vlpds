import { chromium } from 'playwright'

const origin = process.argv[2]
let input = ''
for await (const part of process.stdin) input += part
const { human, humanDid, ownerDid, oauthOrigin, password, operation } = JSON.parse(input)
const issuer = new URL(oauthOrigin).origin
const browser = await chromium.launch(process.env.EXP713_CHROME ? { executablePath: process.env.EXP713_CHROME } : {})
try {
  const context = await browser.newContext()
  await context.route(`${issuer}/xrpc/vlpds.groupChat.*`, async (route) => {
    const target = new URL(route.request().url())
    const response = await route.fetch({ url: origin + target.pathname + target.search })
    await route.fulfill({ response })
  })
  const page = await context.newPage()
  await page.goto(`${issuer}/account/group-chat/invite/${encodeURIComponent(ownerDid)}/${operation}`)
  await page.getByLabel('Handle, DID or email').fill(human)
  await page.getByLabel('Password', { exact: true }).fill(password)
  await page.getByRole('button', { name: 'Sign in', exact: true }).click()
  await page.getByRole('button', { name: 'Authorize chat access' }).click()

  const select = page.locator('form[action="/oauth/authorize/select"]')
  const signIn = page.locator('form[action="/oauth/authorize/sign-in"]:has(button[value="sign-in"])')
  const allow = page.locator('form[action="/oauth/authorize/consent"] button[value="allow"]')
  await select.or(signIn).or(allow).first().waitFor({ timeout: 8000 })
  if (await select.first().isVisible()) {
    const account = select.locator(`input[name="did"][value="${humanDid}"]`)
    const choice = await account.count() ? account : select.locator('input[name="did"][value=""]')
    await choice.locator('..').locator('button').click()
  }
  await signIn.or(allow).first().waitFor()
  if (await signIn.isVisible()) {
    await signIn.locator('input[name="identifier"]').fill(human)
    await signIn.locator('input[name="password"]').fill(password)
    await signIn.locator('button[value="sign-in"]').click()
  }
  await allow.click()
  await page.getByRole('heading', { name: 'Scoped Space creation' }).waitFor({ timeout: 8000 })
  const message = 'Human invitee browser message'
  await page.getByLabel('Message', { exact: true }).fill(message)
  await page.getByRole('button', { name: 'Send', exact: true }).click()
  await page.getByRole('list', { name: 'Messages' }).getByText(message, { exact: true }).waitFor()
  await page.reload()
  await page.getByRole('list', { name: 'Messages' }).getByText(message, { exact: true }).waitFor()
  await context.unrouteAll({ behavior: 'wait' })
} finally {
  await browser.close()
}

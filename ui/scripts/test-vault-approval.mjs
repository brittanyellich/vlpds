// Run after npm run build. All requests are intercepted, including static assets.
import assert from 'node:assert/strict'
import { chromium } from 'playwright'
import { owner, first, second, third, pair, csrf, access, proposal } from '../test/vaultPairs.fixture.mjs'

const browser = await chromium.launch({ executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH })
try {
  const page = await browser.newPage({ viewport: { width: 375, height: 812 }, serviceWorkers: 'block' })
  page.setDefaultTimeout(4000)
  const calls = []
  const errors = []
  let rows = [first, second, third]
  let incomplete = false
  let stale = true
  let swap = false
  const fresh = pair('d', 'alpha', 10487, 'd')
  const deadline = Math.floor(Date.now() / 1000) + 1729
  fresh.terms.expires = deadline
  fresh.terms.jkt = 'aA0_-Zz9'.repeat(5) + 'b-Q'
  const grouped = fresh.terms.jkt.match(/.{1,4}/g).join(' ')
  page.on('pageerror', error => errors.push(error.message))
  await page.addInitScript(session => sessionStorage.setItem('vlpds.session', JSON.stringify(session)), owner)
  await page.route('**/*', async route => {
    const req = route.request()
    const { origin, pathname } = new URL(req.url())
    if (origin !== 'https://pds.example') return route.abort()
    if (pathname === '/account/vault-approval') return route.fulfill({ path: 'dist/index.html' })
    if (/^\/(assets|fonts)\/[\w.-]+$/.test(pathname)) return route.fulfill({ path: 'dist' + pathname })
    if (pathname === '/xrpc/com.atproto.server.describeServer') return route.fulfill({ json: {} })
    if (pathname !== '/account/vault-read') return route.abort()
    const body = req.postDataJSON()
    calls.push(body)
    if (body.action === 'list') return route.fulfill({ json: { pairs: rows, incomplete } })
    if (body.action === 'review-current') {
      return route.fulfill({ json: { ...(swap ? first : second), csrf, access } })
    }
    if (body.action === 'revoke') {
      if (stale) return route.fulfill({ status: 403 })
      rows = [first, third]
      return route.fulfill({ status: 204 })
    }
    if (body.action === 'review') {
      fresh.terms.pages = body.pages
      return route.fulfill({ json: { ...fresh, csrf, access } })
    }
    if (body.action === 'approve') {
      rows.push(fresh)
      return route.fulfill({ status: 204 })
    }
    return route.abort()
  })
  const button = name => page.getByRole('button', { name, exact: true })
  const articles = page.locator('main article')
  const target = articles.filter({ hasText: second.terms.agent })
  const waitForList = async count => {
    await articles.nth(count - 1).waitFor()
    assert.equal(await articles.count(), count)
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth))
  }
  const reviewTarget = () => target.getByRole('button', { name: 'Review withdrawal' }).click()
  const fill = async ({ terms }) => {
    for (const k of ['agent', 'skey', 'client', 'expires']) await page.locator('input[name=' + k + ']').fill(String(terms[k]))
    const input = page.locator('[name=jkt]')
    await input.fill('')
    await input.focus()
    await page.keyboard.insertText(terms === fresh.terms ? grouped : terms.jkt)
    assert.equal(await input.inputValue(), terms === fresh.terms ? grouped : terms.jkt)
  }
  await page.goto('https://pds.example/account/vault-approval?agent=ignored&pages=whole')
  await waitForList(3)
  assert.equal(await page.locator('[name=mode]').inputValue(), '')
  assert.equal(await page.locator('[name=agent]').inputValue(), '')
  assert.ok(calls.every(c => c.action === 'list'))
  for (const text of [owner.did, second.terms.skey, second.terms.client, 'page1', 'page2',
    new Date(second.terms.expires * 1000).toISOString(), new Date(second.lastUsed * 1000).toISOString()])
    assert.ok((await target.innerText()).includes(text))
  await fill(first)
  await page.locator('[name=mode]').selectOption('whole')
  await button('Review read access').click()
  await page.getByText(/Withdraw this reader’s existing/).waitFor()
  assert.ok(calls.every(c => c.action === 'list'))
  swap = true
  await reviewTarget()
  await page.getByText(/Could not confirm/).waitFor()
  assert.equal(await button('Withdraw this approval').count(), 0)
  swap = false
  await reviewTarget()
  await button('Withdraw this approval').waitFor()
  assert.equal(await page.locator('[name=password]').count(), 0)
  assert.deepEqual(calls.at(-1), { action: 'review-current', agent: second.terms.agent,
    skey: second.terms.skey, version: second.version })
  await button('Withdraw this approval').click()
  await waitForList(3)
  assert.equal(calls.at(-1).action, 'list')
  assert.equal(calls.filter(c => c.action === 'revoke').length, 1)
  // An unreadable record and a missing audit must not block an unrelated withdrawal.
  const warning = page.getByText(/approval list is incomplete/)
  incomplete = true
  rows = [first, null, { ...second, lastUsed: null }, third]
  await button('Refresh').click()
  await warning.waitFor()
  await waitForList(3)
  assert.match(await target.innerText(), /Unavailable/)
  assert.equal(await button('Review read access').count(), 0)
  stale = false
  await reviewTarget()
  await button('Withdraw this approval').waitFor()
  assert.ok(await warning.isVisible())
  await button('Withdraw this approval').click()
  await waitForList(2)
  assert.equal(await target.count(), 0)
  assert.deepEqual(calls.at(-2), { action: 'revoke', ...proposal(second.terms), version: second.version, csrf })
  assert.ok(await warning.isVisible())
  assert.equal(await button('Review read access').count(), 0)
  rows = []
  await button('Refresh').click()
  await page.getByText(/No verified approvals/).waitFor()
  assert.equal(await page.getByText('No approvals on file.').count(), 0)
  assert.equal(await button('Review read access').count(), 0)
  incomplete = false
  rows = [first, third]
  await button('Refresh').click()
  await waitForList(2)
  assert.equal(await warning.count(), 0)
  await fill(fresh)
  await page.locator('[name=mode]').selectOption('whole')
  const expiry = page.locator('[name=expires]')
  await expiry.fill(String(deadline * 1000))
  await button('Review read access').click()
  await page.getByText(/Paste the exact client expiry/).waitFor()
  assert.equal(calls.filter(c => c.action === 'review').length, 0)
  await expiry.fill(new Date(deadline * 1000).toISOString())
  await button('Review read access').click()
  await button('Approve this reader').waitFor()
  assert.equal(calls.at(-1).pages, 'whole')
  assert.equal(calls.at(-1).expires, deadline)
  assert.equal(calls.at(-1).jkt, fresh.terms.jkt)
  await page.getByText(grouped, { exact: true }).waitFor()
  await page.getByText(new RegExp(deadline + ' Unix seconds')).waitFor()
  await button('Cancel').click()
  await waitForList(2)
  assert.equal(calls.filter(c => c.action === 'approve').length, 0)
  await fill(fresh)
  await page.locator('[name=mode]').selectOption('drill')
  await page.locator('textarea').fill('one\none')
  await button('Review read access').click()
  await page.getByText(/one to six unique/).waitFor()
  assert.equal(calls.filter(c => c.action === 'review').length, 1)
  await page.locator('textarea').fill('one\ntwo')
  await button('Review read access').click()
  await button('Approve this reader').waitFor()
  assert.match(await page.locator('main').innerText(), /whole vault, including channels and messages/)
  assert.match(await page.locator('main').innerText(), /shared Mac/)
  assert.deepEqual(calls.at(-1).pages, ['one', 'two'])
  assert.equal(calls.filter(c => c.action === 'approve').length, 0)
  // Corruption discovered after review must stop proof from leaving the page.
  rows = [first, third, { ...second, version: '' }]
  await page.locator('[name=password]').fill('never-transmit')
  await page.locator('[name=factor]').fill('654321')
  await button('Approve this reader').click()
  await warning.waitFor()
  await waitForList(2)
  assert.equal(calls.filter(c => c.action === 'approve').length, 0)
  assert.ok(!JSON.stringify(calls).includes('never-transmit'))
  assert.equal(await button('Review read access').count(), 0)
  rows = [first, third]
  await button('Refresh').click()
  await fill(fresh)
  await page.locator('[name=mode]').selectOption('drill')
  await page.locator('textarea').fill('one\ntwo')
  await button('Review read access').click()
  await page.locator('[name=password]').fill('fixture')
  await page.locator('[name=factor]').fill('123456')
  await button('Approve this reader').click()
  await waitForList(3)
  assert.deepEqual(calls.filter(c => c.action === 'approve'), [{ action: 'approve', ...proposal(fresh.terms),
    version: fresh.version, csrf, password: 'fixture', factor: '123456' }])
  assert.deepEqual(errors, [])
  console.log('Vault approval passed: isolated mocks, mobile layout, individual consent, partial lists, stale and cross-pair withdrawal.')
} finally {
  await browser.close()
}

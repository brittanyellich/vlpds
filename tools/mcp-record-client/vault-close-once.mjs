// Operator drill only. No automatic login retry, refresh rotation or credential cache.
import { boundedFetch, withGrant } from './login.mjs'
import { plan, receipt, transport, verify } from './vault-card.mjs'

function check(ok) { if (!ok) throw Error('Closure incomplete') }

export async function closeOnce(input, openBrowser, confirmKey, mode, confirmWithdrawal, report) {
  let audit
  try {
    const c = plan(input)
    check(c.tool === 'list_vaults' && ['withdraw', 'oauth'].includes(mode))
    audit = await receipt(c)
    await audit.record('started')
    let approved, session, tokens, start, sent = false, denied = false, attempted = false
    const wire = transport(c, () => approved)
    const refresh = boundedFetch(c.issuer, c.agent, async request => {
      check(!sent && request.method === 'POST' && request.url === c.issuer + '/oauth/token')
      const form = new URLSearchParams(await request.clone().text())
      check(form.get('client_id') === c.clientId && form.get('grant_type') === 'refresh_token' &&
        form.get('refresh_token') === tokens.refresh_token && request.headers.has('dpop'))
      sent = true
      return fetch(request, { redirect: 'error', signal: AbortSignal.timeout(15000) })
    })
    let phase = 'login'
    async function send(input, init) {
      const req = new Request(input, init)
      if (phase === 'login' || phase === 'cleanup') return wire.send(req)
      if (phase === 'access') {
        check(!attempted && req.url === c.issuer + '/mcp')
        attempted = true
        return wire.send(req)
      }
      const res = await refresh(req)
      denied = res.status === 400 && (await res.clone().json()).error === 'invalid_grant'
      return res
    }
    async function prove() {
      const expires = Date.parse(tokens.expires_at)
      check(expires > Date.now() && tokens.refresh_token)
      phase = 'access'
      try {
        // Bypass fetchHandler's automatic 401 refresh. Keep the same in-memory proof key.
        const response = await session.dpopFetch(c.issuer + '/mcp', {
          method: 'POST', redirect: 'error',
          headers: { authorization: 'DPoP ' + tokens.access_token, 'content-type': 'application/json' },
          body: JSON.stringify({ jsonrpc: '2.0', id: 4, method: 'tools/call',
            params: { name: 'list_vaults', arguments: {} } }),
        })
        check(response.status === 401 && Date.now() < expires)
        phase = 'refresh'
        try {
          await session.server.request('token', { grant_type: 'refresh_token', refresh_token: tokens.refresh_token })
        } catch { /* Only the exact issuer response below counts. */ }
        check(sent && denied && Date.now() < expires && performance.now() - start < 60000)
        await audit.record('access-denied-refresh-invalid-grant')
      } finally { phase = 'cleanup' }
    }
    await withGrant(c.issuer, c.agent, c.scope, send, async s => {
      session = s
      await verify(c, s, audit)
      tokens = await s.getTokenSet(false)
      if (mode === 'withdraw') {
        check(await confirmWithdrawal() === true)
        start = performance.now()
        await prove()
      } else start = performance.now()
    }, undefined, openBrowser, c.port, async jkt => {
      check(!approved && await confirmKey(jkt) === true)
      approved = jkt
      return true
    })
    check(wire.acknowledged())
    if (mode === 'oauth') await prove()
    await audit.record('revoke-acknowledged')
    report('Access 401. Refresh 400 invalid_grant. Stopped.')
    return 1 // Deliberate terminal denial, never resume the session.
  } catch {
    report('Closure incomplete. Stop.')
    return 2
  } finally { await audit?.close() }
}

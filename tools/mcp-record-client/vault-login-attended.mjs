// Shared attended adapter. Importing it does not open a terminal or browser.
import { loginOnly, loginPlan } from './vault-login-only.mjs'
import { checkPorts, displayPair } from './vault-pair.mjs'

export async function attendedLogin(input, registry, { openBrowser, approve, withdraw }) {
  const card = loginPlan(input)
  checkPorts(card, registry)
  const deadline = AbortSignal.timeout(Math.max(0, card.expires * 1000 - Date.now()))
  return loginOnly(card, openBrowser,
    jkt => approve(displayPair(card, jkt), deadline, jkt),
    () => withdraw(deadline))
}

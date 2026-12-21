type Owner = { did: string; accessJwt: string }
type Pin = { jkt: string; expires: number }
type Terms = Pin & { agent: string; owner: string; skey: string; client: string; action: 'read' }
export type Review = { terms: Terms; csrf: string; access: string; current: boolean }
const valid = (v: unknown) => typeof v === 'string' && /^[A-Za-z0-9_-]{43}$/.test(v)
const unavailable = () => new Error('Vault review unavailable')

function post(s: Owner, signal: AbortSignal, body: object) {
  if (location.protocol !== 'https:' || !s.accessJwt) throw unavailable()
  return fetch('/account/vault-read', {
    method: 'POST', credentials: 'same-origin', mode: 'same-origin', redirect: 'error',
    cache: 'no-store', referrerPolicy: 'no-referrer', signal,
    headers: { Authorization: 'Bearer ' + s.accessJwt, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
}

export async function review(s: Owner, signal: AbortSignal, pin?: Pin): Promise<Review> {
  if (pin && (!valid(pin.jkt) || !Number.isSafeInteger(pin.expires))) throw unavailable()
  const r = await post(s, signal, pin ? { action: 'review', jkt: pin.jkt, expires: pin.expires }
    : { action: 'review-current', jkt: '', expires: 0 })
  if (r.status !== 200 || r.headers.get('content-type')?.split(';')[0] !== 'application/json') throw unavailable()
  const { terms: t, csrf, access } = await r.json()
  if (!valid(csrf) || !valid(t?.jkt) || !Number.isSafeInteger(t.expires) ||
    t.owner !== s.did || t.agent === t.owner || t.action !== 'read' ||
    ![t.agent, t.client, t.skey, access].every(v => typeof v === 'string' && v.length > 0) ||
    (pin && (t.jkt !== pin.jkt || t.expires !== pin.expires))) throw unavailable()
  return { terms: t, csrf, access, current: !pin }
}

export async function decide(s: Owner, signal: AbortSignal, v: Review, proof?: {password: string; factor: string}) {
  if (v.terms.owner !== s.did || v.current === !!proof || (proof && (!proof.password || !proof.factor))) throw unavailable()
  const { jkt, expires } = v.terms
  const r = await post(s, signal, { action: v.current ? 'revoke' : 'approve', jkt, expires, csrf: v.csrf,
    ...(proof && {password: proof.password, factor: proof.factor}) })
  if (r.status !== 204) throw unavailable()
}

// Display only. Review and decision requests always use the original jkt.
export function groupedFingerprint(jkt: string) {
  if (!valid(jkt)) throw unavailable()
  return jkt.match(/.{1,4}/g)!.join(' ')
}

// The account shell has its own path. Never follow a caller-supplied URL,
// redirect, or return address with account credentials.
const endpoint = '/account/chat/review'
const policy = 'chat-participant-v1:list_rooms,start,history,send'
type Session = { did: string; accessJwt: string }
export type Review = {
  owner: string; agent: string; client: string; resource: string; redirect: string
  host: string; policy: string; csrf: string; digest: string
}

function request(session: Session, signal: AbortSignal, body?: URLSearchParams) {
  if (location.protocol !== 'https:' || !session.accessJwt) throw new Error('Session required')
  return fetch(endpoint, {
    method: body ? 'POST' : 'GET',
    headers: { Authorization: 'Bearer ' + session.accessJwt, Accept: 'application/json' },
    credentials: 'same-origin', mode: 'same-origin', redirect: 'error',
    cache: 'no-store', referrerPolicy: 'no-referrer', signal, body,
  })
}

export async function loadReview(session: Session, signal: AbortSignal): Promise<Review> {
  const r = await request(session, signal)
  if (r.status !== 200 || r.headers.get('content-type')?.split(';')[0] !== 'application/json') throw new Error('Review unavailable')
  const v: Review = await r.json()
  if (v.owner !== session.did || v.policy !== policy || !v.agent?.startsWith('did:') ||
    ![v.client, v.resource, v.redirect].every(s => typeof s === 'string' && s.startsWith('https://')) ||
    ![v.host, v.digest].every(s => typeof s === 'string' && /^[a-f0-9]{64}$/.test(s)) ||
    typeof v.csrf !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(v.csrf)) throw new Error('Invalid review')
  return v
}

export async function decideReview(session: Session, view: Review, signal: AbortSignal, approval?: { password: string; factor: string }) {
  if (view.owner !== session.did || view.policy !== policy) throw new Error('Review changed')
  const body = new URLSearchParams({ decision: approval ? 'approve' : 'deny', csrf: view.csrf })
  if (approval) {
    if (!approval.password) throw new Error('Password required')
    body.set('digest', view.digest)
    body.set('password', approval.password)
    body.set('factor', approval.factor)
  }
  // No automatic retry. The decision may have committed before a lost response.
  const r = await request(session, signal, body)
  if (r.status !== 200 || (await r.text()) !== (approval ? 'Approved' : 'Denied')) throw new Error('Decision unconfirmed')
}

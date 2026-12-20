type Session = { did: string; accessJwt: string }
export type Intent = { owner: string; agent: string; fingerprint: string; csrf: string }
const valid = (s: unknown): s is string => typeof s === 'string' && /^[A-Za-z0-9_-]{43}$/.test(s)
const unavailable = () => new Error('Enrollment unavailable')

async function request(session: Session, signal: AbortSignal, body?: URLSearchParams) {
  if (location.protocol !== 'https:' || !session.accessJwt) throw unavailable()
  return fetch('/account/chat/enrollment', {
    method: body ? 'POST' : 'GET', mode: 'same-origin', credentials: 'same-origin',
    redirect: 'error', cache: 'no-store', referrerPolicy: 'no-referrer',
    headers: { Authorization: 'Bearer ' + session.accessJwt }, body, signal,
  })
}
async function read(r: Response) {
  if (r.status !== 200 || r.headers.get('content-type')?.split(';')[0] !== 'application/json') throw unavailable()
  const data = await r.json()
  if (!valid(data?.csrf)) throw unavailable()
  return data
}
export async function enrollmentIntent(session: Session, signal: AbortSignal): Promise<Intent> {
  const { pilot, csrf } = await read(await request(session, signal))
  const pin = pilot?.host_spki_sha256
  if (pilot?.owner !== session.did || typeof pilot.agent !== 'string' || !pilot.agent.startsWith('did:') ||
    pilot.agent === session.did || !Array.isArray(pin) || pin.length !== 32 ||
    !pin.every(n => Number.isInteger(n) && n>=0 && n<256) || !pin.some(Boolean)) throw unavailable()
  return { owner: session.did, agent: pilot.agent, fingerprint: pin.map(n => n.toString(16).padStart(2,'0')).join(''), csrf }
}
type Step = { decision: 'begin' | 'ready' } | { decision: 'confirm'; password: string; factor: string }
export async function enrollmentStep(session: Session, view: Intent, signal: AbortSignal, step: Step) {
  if (view.owner !== session.did || !valid(view.csrf)) throw unavailable()
  const body = new URLSearchParams({ decision: step.decision, csrf: view.csrf })
  if (step.decision === 'confirm') {
    if (!step.password) throw unavailable()
    body.set('password', step.password)
    body.set('factor', step.factor)
  }
  const r = await request(session, signal, body)
  if (step.decision === 'begin') return { ...view, csrf: (await read(r)).csrf } as Intent
  if (step.decision === 'ready' && r.status === 202) return false
  if (r.status !== 204) throw unavailable()
  return true
}

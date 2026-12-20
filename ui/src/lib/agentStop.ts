type Session = { did: string; accessJwt: string }
export type StopReview = { owner: string; agent: string; csrf: string }
const unavailable = () => new Error('Stop unconfirmed')

export async function agentStop(session: Session, agent: string, review?: StopReview): Promise<StopReview | null> {
  if (location.protocol !== 'https:' || !session.accessJwt || !agent.startsWith('did:') || agent === session.did ||
      (review && (review.agent !== agent || review.owner !== session.did))) throw unavailable()
  const response = await fetch('/account/agent-stop', {
    method: 'POST', mode: 'same-origin', credentials: 'same-origin', cache: 'no-store',
    redirect: 'error', referrerPolicy: 'no-referrer', signal: AbortSignal.timeout(15000),
    headers: { Authorization: 'Bearer ' + session.accessJwt, 'Content-Type': 'application/json' },
    body: JSON.stringify(review ? { action: 'stop', agent, csrf: review.csrf } : { action: 'review', agent }),
  })
  if (review) {
    if (response.status !== 204) throw unavailable()
    return null
  }
  if (response.status !== 200 || response.headers.get('content-type')?.split(';')[0] !== 'application/json') throw unavailable()
  const data = await response.json()
  if (data?.owner !== session.did || data.agent !== agent || typeof data.csrf !== 'string' ||
      !/^[A-Za-z0-9_-]{43}$/.test(data.csrf)) throw unavailable()
  return data
}

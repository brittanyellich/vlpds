type Owner = { did: string; accessJwt: string }
export type Pages = 'whole' | readonly string[]
export type Proposal = {
  agent: string
  skey: string
  client: string
  jkt: string
  expires: number
  pages: Pages
}
export type Terms = Readonly<Proposal & { owner: string; action: 'read' }>
export type Pair = Readonly<{ terms: Terms; version: string; lastUsed: number | null }>
export type Review = Readonly<{ terms: Terms; version: string; csrf: string; access: string; current: boolean }>

const unavailable = () => new Error('Vault review unavailable')
const valid = (v: unknown) => typeof v === 'string' && /^[A-Za-z0-9_-]{43}$/.test(v)
const did = (v: unknown) => typeof v === 'string' && /^did:plc:[a-z2-7]{24}$/.test(v)
const key = (v: unknown) => typeof v === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(v)
const timestamp = (v: number) => Number.isSafeInteger(v) && v > 0 && v <= 8640000000000
const now = () => Math.floor(Date.now() / 1000)

function version(v: unknown): string {
  if (typeof v !== 'string' || !v || v.length > 1024) throw unavailable()
  return v
}

export function policy(v: unknown): Pages {
  if (v === 'whole') return v
  if (!Array.isArray(v) || !v.length || v.length > 6 || !v.every(key) || new Set(v).size !== v.length)
    throw unavailable()
  return Object.freeze([...v])
}

// Match the SDK's exact scope and single loopback redirect. Never navigate to a client ID.
function checkClient({ client, owner, skey }: Terms) {
  if (typeof client !== 'string' || client.length > 1024) throw unavailable()
  const redirect = new URLSearchParams(client.split('?')[1]).get('redirect_uri') ?? ''
  const port = Number(/^http:\/\/127\.0\.0\.1:([1-9]\d{3,4})\/callback$/.exec(redirect)?.[1])
  const scope = `atproto space:ink.fieldnotes.vault?authority=${owner}&skey=${skey}&action=read`
  if (!(port >= 1024 && port < 49152) ||
      client !== 'http://localhost?' + new URLSearchParams({ scope, redirect_uri: redirect })) throw unavailable()
}

function terms(s: Owner, t: Terms): Terms {
  if (!did(s.did) || t?.owner !== s.did || !did(t.agent) || t.agent === s.did || t.action !== 'read' ||
      !key(t.skey) || !valid(t.jkt) || !timestamp(t.expires)) throw unavailable()
  // Stored approvals must remain withdrawable even if new client requirements change.
  if (typeof t.client !== 'string' || !/^[!-~]{1,4096}$/.test(t.client)) throw unavailable()
  const { owner, agent, skey, client, jkt, expires, action } = t
  return Object.freeze({ owner, agent, skey, client, jkt, expires, action, pages: policy(t.pages) })
}

async function post(s: Owner, signal: AbortSignal, body: object) {
  if (location.protocol !== 'https:' || !s.accessJwt || !did(s.did) || signal.aborted) throw unavailable()
  const r = await fetch('/account/vault-read', {
    method: 'POST', credentials: 'same-origin', mode: 'same-origin', redirect: 'error',
    cache: 'no-store', referrerPolicy: 'no-referrer', signal,
    headers: { Authorization: 'Bearer ' + s.accessJwt, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  if (signal.aborted) throw unavailable()
  return r
}

async function read(s: Owner, signal: AbortSignal, body: object) {
  const r = await post(s, signal, body)
  if (r.status !== 200 || r.headers.get('content-type')?.split(';')[0] !== 'application/json') throw unavailable()
  const result = await r.json()
  if (signal.aborted || !result) throw unavailable()
  return result
}

export type PairList = { pairs: Pair[]; incomplete: boolean }

export async function listPairs(s: Owner, signal: AbortSignal): Promise<PairList> {
  const result = await read(s, signal, { action: 'list' })
  if (!Array.isArray(result.pairs)) throw unavailable()
  // Only an explicit complete response permits new approvals. Isolate damaged
  // entries, and never choose between two versions of the same owner pair.
  let incomplete = result.incomplete !== false
  const verified = new Map<string, Pair>()
  const seen = new Set<string>()
  for (const row of result.pairs) {
    const t = row?.terms
    if (!did(t?.agent) || !key(t?.skey) || t.owner !== s.did) {
      incomplete = true
      continue
    }
    const id = JSON.stringify([t.agent, t.skey])
    if (seen.has(id)) {
      verified.delete(id)
      incomplete = true
      continue
    }
    seen.add(id)
    try {
      const lastUsed = timestamp(row.lastUsed) ? row.lastUsed : null
      if (lastUsed !== row.lastUsed) incomplete = true
      verified.set(id, Object.freeze({ terms: terms(s, t), version: version(row.version), lastUsed }))
    } catch {
      incomplete = true
    }
  }
  return { pairs: [...verified.values()], incomplete }
}

// A decision can consume only the immutable review returned to this session, once.
const pending = new WeakMap<Review, Owner>()

export async function review(s: Owner, signal: AbortSignal, input: Proposal | Pair): Promise<Review> {
  const current = 'terms' in input
  const expected = terms(s, current ? input.terms : { ...input, owner: s.did, action: 'read' })
  const { agent, skey, client, jkt, expires, pages } = expected
  if (!current) checkClient(expected)
  if (!current && (expires <= now() || expires > now() + 14 * 86400)) throw unavailable()
  const result = await read(s, signal, current
    ? { action: 'review-current', agent, skey, version: version(input.version) }
    : { action: 'review', agent, skey, client, jkt, expires, pages })
  const actual = terms(s, result.terms)
  if (JSON.stringify(actual) !== JSON.stringify(expected) || (current && input.version !== result.version) ||
      !valid(result.csrf) || typeof result.access !== 'string' || !result.access.trim() || result.access.length > 4096)
    throw unavailable()
  const view = Object.freeze({ terms: actual, csrf: result.csrf, access: result.access,
    current, version: version(result.version) })
  pending.set(view, s)
  return view
}

export async function decide(s: Owner, signal: AbortSignal, v: Review, proof?: { password: string; factor: string }) {
  if (pending.get(v) !== s || v.terms.owner !== s.did || v.current === !!proof ||
      (proof && (!proof.password || !proof.factor || v.terms.expires <= now()))) throw unavailable()
  pending.delete(v)
  const { agent, skey, client, jkt, expires, pages } = v.terms
  const r = await post(s, signal, { action: v.current ? 'revoke' : 'approve', agent, skey, client, jkt,
    expires, pages, version: v.version, csrf: v.csrf, ...(proof && { password: proof.password, factor: proof.factor }) })
  if (r.status !== 204) throw unavailable()
}

// Accept only the client's exact UTC representations. Never round or extend a deadline.
export function exactExpiry(text: string) {
  const current = now()
  const seconds = /^[1-9]\d{9}$/.test(text) ? Number(text) : Date.parse(text) / 1000
  if (!timestamp(seconds) || seconds <= current || seconds > current + 14 * 86400 ||
      (String(seconds) !== text && new Date(seconds * 1000).toISOString() !== text)) throw unavailable()
  return seconds
}

export function pastedFingerprint(text: string) {
  if (valid(text)) return text
  const raw = text.replace(/ /g, '')
  if (groupedFingerprint(raw) !== text) throw unavailable()
  return raw
}

// Review and decision requests always use the original ungrouped jkt.
export function groupedFingerprint(jkt: string) {
  if (!valid(jkt)) throw unavailable()
  return jkt.match(/.{1,4}/g)!.join(' ')
}

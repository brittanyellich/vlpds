import { useEffect, useRef, useState } from 'react'
import { Field, Loading, Notice } from '../../components/ui'
import { decideReview, loadReview, type Review } from '../../lib/chatReview'
import { getSession, type Session } from '../../lib/xrpc'

export function ChatReview({ session }: { session: Session }) {
  const [view, setView] = useState<Review>()
  const [status, setStatus] = useState<'loading' | 'ready' | 'sending' | 'unavailable' | 'unknown' | 'approved' | 'denied'>('loading')
  const password = useRef<HTMLInputElement>(null)
  const factor = useRef<HTMLInputElement>(null)
  const active = useRef<AbortController | null>(null)
  // The parent remounts on DID change. A same-owner token rotation must
  // never replace the request under a password the owner already typed.
  const initial = useRef(session)
  const submitted = useRef(false)
  useEffect(() => {
    const ctl = new AbortController()
    active.current = ctl
    void loadReview(initial.current, ctl.signal).then(v => {
      if (!ctl.signal.aborted) { setView(v); setStatus('ready') }
    }).catch(() => { if (!ctl.signal.aborted) setStatus('unavailable') })
    return () => ctl.abort()
  }, [])

  async function submit(approve: boolean) {
    const signal = active.current?.signal
    if (!view || !signal || signal.aborted || submitted.current || status !== 'ready') return
    const current = getSession()
    if (!current || current.did !== view.owner) { setStatus('unavailable'); return }
    submitted.current = true
    setStatus('sending')
    const approval = approve ? { password: password.current!.value, factor: factor.current!.value.trim() } : undefined
    if (password.current) password.current.value = ''
    if (factor.current) factor.current.value = ''
    try {
      await decideReview(current, view, signal, approval)
      setStatus(approve ? 'approved' : 'denied')
    } catch { setStatus('unknown') }
  }

  if (status === 'unavailable') return <Notice kind="warn">No review is available for this session. Check the pending request and <a href="/oauth/account">sign in on this device</a> as the same owner, then return here.</Notice>
  if (status === 'unknown') return <Notice kind="warn">Couldn’t confirm the decision. Check the request status before trying again.</Notice>
  if (status === 'approved' || status === 'denied') return <Notice kind="ok">Chat access {status}.</Notice>
  if (!view || status !== 'ready') return <Loading />
  return <section className="card" style={{ overflowWrap: "anywhere" }}>
    <h1>Allow Chat access?</h1>
    <p>Signed in as <strong>{view.owner}</strong></p>
    <p><strong>{view.agent}</strong> can list, read and send messages in all current and future rooms it belongs to. It cannot join or administer rooms.</p>
    <p>Access lasts up to 90 days and expires after 30 idle days. You can revoke it sooner.</p>
    <details><summary>Check app and host</summary>
      <div style={{ overflowWrap: 'anywhere' }}><p>Client {view.client}</p><p>Service {view.resource}</p><p>Return address {view.redirect}</p><p>Host key SHA-256 <code>{view.host}</code></p></div>
    </details>
    <form method="post" onSubmit={e => { e.preventDefault(); void submit(true) }}>
      <Field label="Confirm your account password"><input ref={password} type="password" autoComplete="current-password" required /></Field>
      <Field label="Verification code if required"><input ref={factor} autoComplete="one-time-code" /></Field>
      <button className="btn primary" type="submit">Approve Chat access</button>
      <button type="button" className="btn" onClick={() => void submit(false)}>Deny request</button>
    </form>
  </section>
}

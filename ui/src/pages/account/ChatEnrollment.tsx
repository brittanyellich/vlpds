import { useEffect, useRef, useState } from 'react'
import { Field, Loading, Notice } from '../../components/ui'
import { enrollmentIntent, enrollmentStep, type Intent } from '../../lib/chatEnrollment'
import { getSession, type Session } from '../../lib/xrpc'

export function ChatEnrollment({ session }: { session: Session }) {
  const [view, setView] = useState<Intent>()
  const [phase, setPhase] = useState<'begin'|'ready'|'confirm'|'done'|'unknown'|'unavailable'>('begin')
  const [busy, setBusy] = useState(false)
  const [waiting, setWaiting] = useState(false)
  const first = useRef(session)
  const active = useRef<AbortController | null>(null)
  const lock = useRef(false)
  const password = useRef<HTMLInputElement>(null)
  const factor = useRef<HTMLInputElement>(null)
  useEffect(() => {
    const ctl = new AbortController()
    active.current = ctl
    void enrollmentIntent(first.current, ctl.signal).then(v => {
      if (!ctl.signal.aborted) setView(v)
    }).catch(() => { if (!ctl.signal.aborted) setPhase('unavailable') })
    return () => ctl.abort()
  }, [])

  async function advance() {
    const signal = active.current?.signal
    if (!signal || signal.aborted || !view || lock.current || (phase !== 'begin' && phase !== 'ready' && phase !== 'confirm')) return
    const current = getSession()
    if (!current || current.did !== view.owner) { setPhase('unavailable'); return }
    lock.current = true
    setBusy(true)
    const step = phase === 'confirm' ? { decision: phase, password: password.current!.value, factor: factor.current!.value.trim() } as const : { decision: phase } as const
    if (password.current) password.current.value = ''
    if (factor.current) factor.current.value = ''
    try {
      const result = await enrollmentStep(current, view, signal, step)
      if (signal.aborted) return
      if (typeof result === 'object') { setView(result); setPhase('ready') }
      else if (!result) setWaiting(true)
      else setPhase(phase === 'ready' ? 'confirm' : 'done')
    } catch { if (!signal.aborted) setPhase(phase === 'confirm' ? 'unknown' : 'unavailable') }
    finally { if (!signal.aborted) { lock.current = false; setBusy(false) } }
  }

  if (phase === 'unavailable') return <Notice kind="warn">Enrollment unavailable. <a href="/oauth/account">Sign in as the owner</a> on this device, then return here within five minutes. A pending request may take up to five minutes to expire.</Notice>
  if (phase === 'unknown') return <Notice kind="warn">Couldn’t confirm enrollment. Check the account status before starting again. Your password won’t be resubmitted.</Notice>
  if (phase === 'done') return <Notice kind="ok">Agent enrolled. Chat access needs a separate approval.</Notice>
  if (!view) return <Loading />
  return <section className="card" style={{ overflowWrap: 'anywhere' }}>
    <h1>Enroll an existing agent</h1>
    <p>Owner <strong>{view.owner}</strong></p><p>Agent <strong>{view.agent}</strong></p>
    <p>Compare this host key fingerprint with your trusted setup record.</p>
    <code>{view.fingerprint}</code>
    {phase === 'begin' && <p>This links the agent to your account for future approvals. It grants no Chat access.</p>}
    {phase === 'ready' && <p>{waiting ? 'Still waiting for the host. ' : ''}Complete the proof on the trusted host, then check here.</p>}
    <form method="post" onSubmit={e => { e.preventDefault(); void advance() }}>
      {phase === 'confirm' && <>
        <p>Host verified. Sign in once as the agent.</p>
        <input hidden readOnly type="text" autoComplete="username" value={view.agent} />
        <Field label="Agent password"><input required ref={password} type="password" autoComplete="new-password" /></Field>
        <Field label="Agent verification code if required"><input ref={factor} autoComplete="one-time-code" /></Field>
      </>}
      <button type="submit" className="btn primary" disabled={busy}>{busy ? 'Working…' : phase === 'begin' ? 'Begin enrollment' : phase === 'ready' ? 'Check host proof' : 'Enroll agent'}</button>
    </form>
  </section>
}

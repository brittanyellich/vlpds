import { useEffect, useRef, useState } from 'react'
import { getSession, type Session } from '../../lib/xrpc'
import { review, decide, groupedFingerprint, type Review } from '../../lib/vaultApproval'

export function VaultApproval({ session }: {session: Session}) {
  const [view, show] = useState<Review>()
  const [busy, setBusy] = useState(false)
  const [status, report] = useState('')
  const active = useRef<AbortController | null>(null)
  useEffect(() => () => active.current?.abort(), [])
  async function run(work: (signal: AbortSignal) => Promise<void>) {
    if (active.current || getSession()?.did !== session.did) return
    const ctrl = active.current = new AbortController()
    setBusy(true)
    report('')
    try { await work(ctrl.signal) }
    catch { show(undefined); report('Could not confirm the result. Review the current approval before trying again.') }
    finally { active.current = null; setBusy(false) }
  }
  return <section className="card">
    <h2>Vault read access</h2>
    <p role="status">{status}</p>
    {!view ? <>
      <p>Copy the fingerprint directly from your trusted local client. Never use one supplied by an agent.</p>
      <form method="post" onSubmit={e => {
        e.preventDefault()
        const jkt = new FormData(e.currentTarget).get('fingerprint') as string
        const expires = Math.floor(Date.now()/1000) + 3600
        void run(async signal => show(await review(session, signal, {jkt, expires})))
      }}>
        <label>Client fingerprint <input required name="fingerprint" autoComplete="off" minLength={43} maxLength={43} /></label>
        <button disabled={busy}>Review one-hour access</button>
      </form>
      <button disabled={busy} onClick={() => void run(async signal => show(await review(session, signal)))}>
        Review current approval for revocation
      </button>
    </> : <>
      <p>{view.access}</p>
      <dl style={{overflowWrap:'anywhere'}}>
        {Object.entries(view.terms).map(([k,v]) => <div key={k}><dt>{k === 'jkt' ? 'Client fingerprint (jkt)' : k}</dt>
          <dd>{k === 'jkt' ? <code dir="ltr">{groupedFingerprint(view.terms.jkt)}</code>
            : k === 'expires' ? new Date(Number(v)*1000).toISOString() : v}</dd></div>)}
      </dl>
      {view.current ?
        <button disabled={busy} onClick={() => void run(async signal => {
          await decide(session, signal, view)
          show(undefined); report('Approval revoked. Check the OAuth grant separately.')
        })}>Revoke this approval</button> :
        <form method="post" onSubmit={e => {
          e.preventDefault()
          const form = e.currentTarget
          const password = (form.elements.namedItem('password') as HTMLInputElement).value
          const factor = (form.elements.namedItem('factor') as HTMLInputElement).value
          form.reset()
          void run(async signal => {
            await decide(session, signal, view, {password, factor})
            show(undefined); report('Approved. Continue in the local client.')
          })
        }}>
          <p>Before entering your password, compare every fingerprint character with your terminal.
            Ignore only the grouping spaces. Stop on any difference. Check every other field.
            Approving replaces any current approval.</p>
          <label>Owner password <input required type="password" name="password" autoComplete="current-password" /></label>
          <label>Authenticator code <input required name="factor" inputMode="numeric" autoComplete="one-time-code" /></label>
          <button disabled={busy}>Approve read access</button>
        </form>}
      <button disabled={busy} onClick={() => show(undefined)}>Cancel</button>
    </>}
  </section>
}

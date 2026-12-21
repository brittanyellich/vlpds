import { useEffect, useRef, useState, type FormEvent } from 'react'
import { Field, Notice, Panel } from '../../components/ui'
import { getSession, type Session } from '../../lib/xrpc'
import { decide, exactExpiry, groupedFingerprint, pastedFingerprint, listPairs, policy, review, type PairList, type Review, type Terms } from '../../lib/vaultApproval'

const date = (seconds: number) => new Date(seconds * 1000).toISOString()

function Details({ terms: t }: { terms: Terms }) {
  return <dl>
    <dt>Reader DID</dt><dd><code>{t.agent}</code></dd>
    <dt>Owner DID</dt><dd><code>{t.owner}</code></dd>
    <dt>FieldNotes vault key</dt><dd><code>{t.skey}</code></dd>
    <dt>MCP read policy</dt><dd>{t.pages === 'whole' ? 'Whole vault' :
      <>Drill pages only<ul>{t.pages.map(key => <li key={key}><code>{key}</code></li>)}</ul></>}</dd>
    <dt>Expires (UTC)</dt><dd>{date(t.expires)} · {t.expires} Unix seconds{t.expires <= Date.now() / 1000 && ' (expired)'}</dd>
    <dt>Client ID</dt><dd><code>{t.client}</code></dd>
    <dt>Client fingerprint (JKT)</dt><dd><code dir="ltr">{groupedFingerprint(t.jkt)}</code></dd>
  </dl>
}

function Disclosure({ access }: { access: string }) {
  return <Notice kind="warn">
    <p>{access}</p>
    <p>The OAuth grant covers the whole vault, including channels and messages in General and other chats.
      A drill limits MCP page reads only.</p>
    <p>On a shared Mac, approving a reader does not isolate the key from other agents under your account.</p>
  </Notice>
}

function NewApproval({ busy, submit }: { busy: boolean; submit: (e: FormEvent<HTMLFormElement>) => void }) {
  const [mode, setMode] = useState('')
  return <Panel title="Approve one reader" desc="Copy these details directly from your trusted local client. Never use values sent by an agent.">
    <form method="post" autoComplete="off" onSubmit={submit}>
      <Field label="Reader DID"><input required name="agent" maxLength={32} /></Field>
      <Field label="FieldNotes vault key"><input required name="skey" maxLength={128} /></Field>
      <Field label="Client ID"><input required name="client" maxLength={1024} /></Field>
      <Field label="Client fingerprint (JKT)" hint="Paste all 43 characters, with or without the client’s grouping spaces.">
        <input required name="jkt" spellCheck={false} autoCapitalize="none" />
      </Field>
      <Field label="MCP read policy">
        <select required name="mode" value={mode} onChange={e => setMode(e.target.value)}>
          <option value="">Choose a policy</option>
          <option value="drill">Drill pages only</option>
          <option value="whole">Whole vault</option>
        </select>
      </Field>
      {mode === 'drill' && <Field label="Page keys" hint="Enter one to six distinct record keys, one per line, in client order.">
        <textarea required name="pages" rows={6} />
      </Field>}
      <Field label="Exact expiry (UTC)" hint="Paste Unix seconds or the ISO UTC timestamp from the client. Maximum 14 days.">
        <input required name="expires" spellCheck={false} />
      </Field>
      <button className="btn" disabled={busy}>Review read access</button>
    </form>
  </Panel>
}

export function VaultApproval({ session }: { session: Session }) {
  const [listing, setListing] = useState<PairList>()
  const pairs = listing?.pairs
  const [view, show] = useState<Review>()
  const [busy, setBusy] = useState(false)
  const [status, report] = useState('')
  const active = useRef<AbortController | null>(null)

  // Only one request sequence may update this screen. Never retry a decision.
  async function run(work?: (signal: AbortSignal) => Promise<Review | PairList | string>) {
    if (active.current || getSession() !== session) return
    const ctrl = active.current = new AbortController()
    const live = () => !ctrl.signal.aborted && getSession() === session
    setBusy(true)
    report('')
    try {
      let message = ''
      if (work) {
        try {
          const result = await work(ctrl.signal)
          if (!live()) return
          if (typeof result !== 'string') {
            if ('pairs' in result) {
              show(undefined)
              setListing(result)
            } else show(result)
            return
          }
          message = result
        } catch {
          if (!live()) return
          message = 'Could not confirm this request. Check the current list and review again.'
        }
      }
      show(undefined)
      setListing(undefined)
      report(message)
      const rows = await listPairs(session, ctrl.signal)
      if (live()) setListing(rows)
    } catch {
      if (live()) report('Current approvals unavailable. Refresh before continuing.')
    } finally {
      if (active.current === ctrl) {
        active.current = null
        setBusy(false)
      }
    }
  }

  useEffect(() => {
    show(undefined)
    setListing(undefined)
    void run()
    return () => {
      active.current?.abort()
      active.current = null
    }
  }, [session])

  useEffect(() => {
    if (!view) return
    // The server accepts five minute buckets, including the current partial minute.
    const timer = window.setTimeout(() => {
      if (!active.current) void run(async () => 'Review timed out. Review the current terms again.')
    }, 4 * 60_000)
    return () => window.clearTimeout(timer)
  }, [view])

  function propose(e: FormEvent<HTMLFormElement>) {
    e.preventDefault()
    const fields = new FormData(e.currentTarget)
    const value = (name: string) => String(fields.get(name) ?? '')
    const agent = value('agent')
    const skey = value('skey')
    if (!pairs || listing?.incomplete) return
    if (pairs.some(p => p.terms.agent === agent && p.terms.skey === skey && p.terms.expires > Date.now() / 1000)) {
      report('Withdraw this reader’s existing approval for this vault before replacing it.')
      return
    }
    let expires, jkt
    try {
      expires = exactExpiry(value('expires'))
    } catch {
      report('Paste the exact client expiry, in the future and within 14 days.')
      return
    }
    try {
      jkt = pastedFingerprint(value('jkt'))
    } catch {
      report('Check the fingerprint and its grouping against the trusted client.')
      return
    }
    let pages
    try {
      pages = policy(value('mode') === 'whole' ? 'whole' : value('pages').split(/\r?\n/))
    } catch {
      report('Enter one to six unique page keys, one per line.')
      return
    }
    void run(async signal => review(session, signal, {
      agent, skey, client: value('client'), jkt, expires, pages,
    }))
  }

  return <section style={{ overflowWrap: 'anywhere', minWidth: 0 }}>
    <h2>FieldNotes vault read access</h2>
    <p>Signed in as <code>{session.did}</code></p>
    <p role="status">{busy ? 'Checking approval…' : status}</p>
    {listing?.incomplete && <Notice kind="warn">
      <p>The approval list is incomplete. Some approvals or usage details are unavailable.</p>
      <p>You can withdraw verified approvals. New approvals are paused until a refresh confirms the complete list.</p>
    </Notice>}
    {view ? <Panel title={view.current ? 'Review withdrawal' : 'Review one approval'}>
      <Details terms={view.terms} />
      <Disclosure access={view.access} />
      {view.current ? <>
        <p>Withdraw only this reader’s approval for this vault. Other approvals stay in place.
          Check the separate OAuth grant as well.</p>
        <button className="btn danger" disabled={busy} onClick={() => void run(async signal => {
          await decide(session, signal, view)
          return 'Approval withdrawn. Check the OAuth grant separately.'
        })}>Withdraw this approval</button>
      </> : <form method="post" onSubmit={e => {
        e.preventDefault()
        const form = e.currentTarget
        const password = (form.elements.namedItem('password') as HTMLInputElement).value
        const factor = (form.elements.namedItem('factor') as HTMLInputElement).value
        form.reset()
        void run(async signal => {
          // Recheck before sending proof. The server also enforces completeness at decision time.
          const latest = await listPairs(session, signal)
          if (latest.incomplete) return latest
          if (getSession() !== session) throw new Error('Session changed')
          await decide(session, signal, view, { password, factor })
          return 'Approved for this reader and vault. Continue in your trusted client.'
        })
      }}>
        <p>Compare every field with your trusted terminal, including every fingerprint character.
          Ignore only the grouping spaces. Stop on any difference.</p>
        <Field label="Owner password"><input required type="password" name="password" autoComplete="current-password" /></Field>
        <Field label="Authenticator code"><input required name="factor" inputMode="numeric" autoComplete="one-time-code" /></Field>
        <button className="btn primary" disabled={busy}>Approve this reader</button>
      </form>}
      <button className="btn" disabled={busy} onClick={() => void run()}>Cancel</button>
    </Panel> : <>
      <Panel title="Individual approvals" actions={<button className="btn" disabled={busy} onClick={() => void run()}>Refresh</button>}>
        {pairs?.length === 0 && <p>{listing?.incomplete
          ? 'No verified approvals are available to display.' : 'No approvals on file.'}</p>}
        {pairs?.map(pair => <article key={JSON.stringify([pair.terms.agent, pair.terms.skey])}>
          <Details terms={pair.terms} />
          <p>Last used (UTC) · {pair.lastUsed !== null ? date(pair.lastUsed) : listing?.incomplete ? 'Unavailable' : 'No use recorded'}</p>
          <button className="btn" disabled={busy} onClick={() => void run(signal => review(session, signal, pair))}>
            Review withdrawal
          </button>
        </article>)}
      </Panel>
      {listing && !listing.incomplete && <NewApproval busy={busy} submit={propose} />}
    </>}
  </section>
}

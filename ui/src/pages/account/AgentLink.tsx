import { useEffect, useState } from 'react'
import { Notice, Spinner } from '../../components/ui'
import { checkLink, confirmLink, type Call, type LinkState } from '../../lib/endorsements'
import { UNCONFIRMED_HANDLE } from './EndorsementList'

/**
 * The second step of creating a linked agent. `unlinked` says this page just
 * submitted the signup without the declaration.
 */
export function AgentLink({ api, owner, agent, unlinked }: { api: Call; owner: string; agent: string; unlinked: boolean }) {
  const [state, setState] = useState<LinkState>()
  const [busy, setBusy] = useState(true)
  const [checked, setChecked] = useState(false)
  const [failed, setFailed] = useState(false)

  async function check(live = () => true) {
    setBusy(true)
    setChecked(false)
    setFailed(false)
    const next = await checkLink(api, owner, agent)
    if (!live()) return
    setState(next)
    setBusy(false)
  }
  useEffect(() => {
    let live = true
    void check(() => live)
    return () => { live = false }
  }, [owner, agent])

  async function confirm() {
    if (busy || !checked || state?.step !== 'confirm') return
    setBusy(true)
    setFailed(false)
    const result = await confirmLink(api, owner, agent, agent)
    setChecked(false)
    setState(result.state)
    setFailed(result.failed)
    setBusy(false)
  }

  if (!state) return <p role="status">Checking the agent’s owner link…</p>
  if (state.step === 'linked') return <Notice kind="ok">Linked. The agent declares you as its owner and you endorse it.</Notice>
  return (
    <>
      {failed && <Notice kind="err">The endorsement was not confirmed. Check the DID and try again.</Notice>}
      {state.step === 'confirm' && (
        <form onSubmit={event => { event.preventDefault(); void confirm() }}>
          <Notice kind="warn">
            This agent declares you as its owner. Endorsing it completes the link by publishing a record in your repository saying the DID below is your agent.
          </Notice>
          <dl className="dl">
            <dt>DID</dt>
            <dd className="mono break">{agent}</dd>
            <dt>Handle</dt>
            <dd>{state.handle ? `@${state.handle}` : <span className="muted">{UNCONFIRMED_HANDLE}</span>}</dd>
          </dl>
          <label className="row">
            <input type="checkbox" checked={checked} disabled={busy} onChange={event => setChecked(event.target.checked)} />
            I confirm this DID is my agent
          </label>
          <button className="btn primary" disabled={!checked || busy}>{busy && <Spinner />}Endorse and link</button>
        </form>
      )}
      {state.step === 'endorsed' && <p role="status">You endorse this agent, but the link couldn’t be confirmed yet.</p>}
      {state.step === 'invalidRecord' && (
        <Notice kind="warn">Your repository already has an endorsement for this DID that isn’t valid. Remove it under “Agents you endorse”, then check again.</Notice>
      )}
      {state.step === 'unconfirmed' && (unlinked
        ? <p>Sign in as the agent to complete its declaration, and approve the matching owner endorsement.</p>
        : <p role="status">Couldn’t confirm the agent’s declaration yet. A new declaration can take a moment to appear. Nothing is linked until you confirm it here.</p>)}
      {state.step !== 'confirm' && (
        <button type="button" className="btn" disabled={busy} onClick={() => void check()}>{busy && <Spinner />}Check link</button>
      )}
    </>
  )
}

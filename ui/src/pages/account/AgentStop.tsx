import { useState } from 'react'
import { Field, Notice, Panel } from '../../components/ui'
import { agentStop, type StopReview } from '../../lib/agentStop'
import { getSession } from '../../lib/xrpc'

export function AgentStop({ owner }: { owner: string }) {
  const [input, setInput] = useState('')
  const [review, setReview] = useState<StopReview>()
  const [state, setState] = useState<'idle' | 'busy' | 'done' | 'failed'>('idle')
  const busy = state === 'busy'
  async function submit() {
    if (busy) return
    const current = getSession()
    if (!current || current.did !== owner) { setState('failed'); return }
    setState('busy')
    try {
      const next = await agentStop(current, input.trim(), review)
      setReview(next ?? undefined)
      setState(next ? 'idle' : 'done')
    } catch {
      setReview(undefined)
      setState('failed')
    }
  }
  return <Panel title="Stop an agent" id="agent-stop">
    <p>Revoke the agent’s PDS sessions and block new sign-ins. Previously issued credentials may still work briefly with other services. You cannot undo this here.</p>
    {state === 'done' ? <Notice kind="ok">Stopped access for {input.trim()}.</Notice> : <>
      {state === 'failed' && <Notice kind="warn">Stop unconfirmed. Check the agent DID and <a href="/oauth/account">sign in as the owner</a> on this device, then retry. If you still cannot confirm, contact the PDS operator immediately.</Notice>}
      {review ? <div style={{ overflowWrap: 'anywhere' }}>
        <p>Owner <strong>{review.owner}</strong></p>
        <p>Stop this agent on the PDS — <strong>{review.agent}</strong>?</p>
        <button type="button" className="btn danger solid" disabled={busy} onClick={submit}>Stop agent</button>
        <button type="button" className="btn" disabled={busy} onClick={() => setReview(undefined)}>Cancel</button>
      </div> : <form onSubmit={event => { event.preventDefault(); void submit() }}>
        <Field label="Enrolled agent DID"><input required autoCapitalize="none" spellCheck={false} autoComplete="off"
          value={input} disabled={busy} onChange={event => setInput(event.target.value)} /></Field>
        <button type="submit" className="btn" disabled={busy || !input.trim()}>Review stop</button>
      </form>}
    </>}
  </Panel>
}

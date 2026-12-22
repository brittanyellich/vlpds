import { useState } from 'react'
import { ErrorNotice, Field, Loading, Notice, Panel, Spinner } from '../../components/ui'
import { useAction, useLoad } from '../../lib/hooks'
import { call, getSession, type CallOpts } from '../../lib/xrpc'
import { endorse, listEndorsements, lookUp, removeEndorsement, type Call, type Lookup } from '../../lib/endorsements'
import { CandidateList, EndorsementList } from './EndorsementList'

function principalCall(principal: string): Call {
  return <T,>(method: string, options: CallOpts) => {
    const session = getSession()
    if (session?.did !== principal) throw new Error('The signed-in account changed')
    return call<T>(method, { ...options, auth: `Bearer ${session.accessJwt}` })
  }
}

export function Endorsements({ principal }: { principal: string }) {
  const api = principalCall(principal)
  const list = useLoad(() => listEndorsements(api, principal), [principal])
  const [input, setInput] = useState('')
  const [found, setFound] = useState<Lookup>()
  const [confirming, setConfirming] = useState<Lookup>()
  const [checked, setChecked] = useState(false)
  const [removing, setRemoving] = useState<string>()
  const [done, setDone] = useState('')

  const look = useAction(async () => {
    setFound(undefined)
    setDone('')
    setFound(await lookUp(api, principal, input))
  })
  const confirm = useAction(async (did: string) => {
    setDone('')
    setChecked(false)
    setConfirming(await lookUp(api, principal, did))
  })
  const write = useAction(async () => {
    if (!confirming || !checked) return
    await endorse(api, principal, confirming.did, confirming.did)
    setDone(`Endorsed ${confirming.did}.`)
    setConfirming(undefined)
    setFound(undefined)
    setInput('')
    list.reload()
  })
  const remove = useAction(async () => {
    if (!removing) return
    await removeEndorsement(api, principal, removing, removing)
    setDone(`Removed the endorsement of ${removing}. That agent is no longer paired with you.`)
    setRemoving(undefined)
    list.reload()
  })
  const removingHandle = removing ? list.data?.entries.find(e => e.rkey === removing)?.handle : undefined
  const busy = look.busy || confirm.busy || write.busy || remove.busy

  return (
    <Panel title="Agents you endorse" id="agent-endorsements"
      desc="Endorse an agent that has declared you as its principal. The endorsement is a public record in your repository, keyed by the agent’s DID.">
      {done && <Notice kind="ok">{done}</Notice>}
      <ErrorNotice error={look.error || confirm.error || write.error || remove.error} />
      {confirming ? (
        <form onSubmit={e => { e.preventDefault(); void write.run() }}>
          {confirming.declares ? (
            <Notice kind="warn">
              {confirming.handle ? <>@{confirming.handle} </> : 'This account '}claims to be your agent. Endorsing publishes a record saying the DID below is your agent. Check it is the agent you created.
            </Notice>
          ) : (
            <Notice kind="err">This account does not declare you as its principal, so it cannot be endorsed.</Notice>
          )}
          <dl className="dl">
            <dt>DID</dt>
            <dd className="mono break">{confirming.did}</dd>
            <dt>Handle</dt>
            <dd>{confirming.handle ? `@${confirming.handle}` : <span className="muted">Not confirmed by the agent’s DID document</span>}</dd>
          </dl>
          <label className="row">
            <input type="checkbox" checked={checked} disabled={!confirming.declares} onChange={e => setChecked(e.target.checked)} />
            I confirm this DID is my agent
          </label>
          <div className="row">
            <button type="button" className="btn" onClick={() => setConfirming(undefined)}>Cancel</button>
            <button className="btn primary" disabled={!confirming.declares || !checked || write.busy}>{write.busy && <Spinner />}Endorse this DID</button>
          </div>
        </form>
      ) : (
        <form onSubmit={e => { e.preventDefault(); void look.run() }}>
          <Field label="Agent handle or DID" hint="The agent must first declare you as its principal from its own account.">
            <input value={input} onChange={e => { setInput(e.target.value); setFound(undefined) }} placeholder="agent.example.com or did:plc:…" spellCheck={false} required />
          </Field>
          <button className="btn" disabled={busy || !input.trim()}>{look.busy && <Spinner />}Check agent</button>
        </form>
      )}
      {found && !confirming && <CandidateList candidates={[found]} onEndorse={did => void confirm.run(did)} busy={busy} />}
      {removing && (
        <Notice kind="warn">
          Remove your endorsement of {removingHandle && <b>@{removingHandle} </b>}<span className="mono break">{removing}</span>? The agent will no longer be paired with you, and loses anything that depends on pairing, such as chats you added it to.{' '}
          <span className="row">
            <button type="button" className="btn" onClick={() => setRemoving(undefined)}>Cancel</button>
            <button type="button" className="btn danger" disabled={remove.busy} onClick={() => void remove.run()}>{remove.busy && <Spinner />}Remove endorsement</button>
          </span>
        </Notice>
      )}
      <ErrorNotice error={list.error} />
      {!list.data && !list.error && <Loading />}
      {list.data && (
        <>
          <EndorsementList entries={list.data.entries} onRemove={rkey => { setDone(''); setRemoving(rkey) }} busy={busy} />
          {list.data.more && <Notice kind="warn">Only the first {list.data.entries.length} endorsements are shown. Remove some to see the rest.</Notice>}
        </>
      )}
      <p className="small muted">
        Paired means the two-way identity check passed when this list loaded: you endorse the agent and its DID document, as this server resolved it, declares you. Pairing alone gives the agent no access. It lets you add the agent to things like chats later, and removing the endorsement ends that.
        Agents you created but have not endorsed are not listed here. Look one up by its handle or DID.
      </p>
    </Panel>
  )
}

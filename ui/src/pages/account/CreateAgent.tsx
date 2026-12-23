import { useEffect, useState, type FormEvent } from 'react'
import { CopyText, Field, Notice, Panel } from '../../components/ui'
import { call, getSession, XrpcError, type CallOpts } from '../../lib/xrpc'
import { listUnfinished, recheck, rememberOperation, type ReadCall, type Rechecked, type UnfinishedOperation } from '../../lib/hireRecovery'
import { AgentLink } from './AgentLink'
import { HireRecovery } from './HireRecovery'

type Operation = { operationId: string; handle: string }
type Provisioning = Operation & { status: 'reserved' | 'pending' | 'needsReconciliation' | 'ready'; did?: string }

function loadOperation(key: string): Operation | null {
  try {
    const saved = JSON.parse(sessionStorage.getItem(key) ?? 'null')
    return typeof saved?.operationId === 'string' && /^[A-Za-z0-9]{1,64}$/.test(saved.operationId) && typeof saved.handle === 'string'
      ? { operationId: saved.operationId, handle: saved.handle }
      : null
  } catch {
    return null
  }
}

function ownerCall<T>(owner: string, method: string, options: CallOpts): Promise<T> {
  const session = getSession()
  if (session?.did !== owner) throw new Error('The signed-in owner changed')
  return call<T>(method, { ...options, auth: `Bearer ${session.accessJwt}` })
}

export function CreateAgent({ owner, suggestedHandle, returnTo, linking }: {
  owner: string
  /** Offer to link the agent to its owner here. The signup handoff page leaves that to its helper. */
  linking?: boolean
  suggestedHandle?: string
  returnTo?: { port: string; state: string }
}) {
  const key = `vlpds.agent.provision.${owner}`
  const [operation, setOperation] = useState(() => loadOperation(key))
  const [result, setResult] = useState<Provisioning>()
  const [busy, setBusy] = useState(!!operation)
  const [missing, setMissing] = useState(false)
  const [error, setError] = useState('')
  const [unlinked, setUnlinked] = useState<string>()
  const differentHandle = !!(operation && suggestedHandle && operation.handle !== suggestedHandle)
  const [typedHandle, setTypedHandle] = useState(suggestedHandle ?? '')
  const [unfinished, setUnfinished] = useState<UnfinishedOperation[]>([])
  const [selected, setSelected] = useState<string>()
  const [rechecked, setRechecked] = useState<Rechecked>()
  const [rechecking, setRechecking] = useState(false)
  const [recoveryError, setRecoveryError] = useState('')
  const read: ReadCall = (method, params) => ownerCall(owner, method, { params })

  // Lost tab: no stored operation, so offer the owner's unfinished ones.
  useEffect(() => {
    if (operation) return
    let live = true
    listUnfinished(read).then(list => { if (live) setUnfinished(list) }, () => { if (live) setUnfinished([]) })
    return () => { live = false }
  }, [owner, !operation])

  async function recheckSelected(operationId: string) {
    setSelected(operationId)
    setRechecked(undefined)
    setRecoveryError('')
    setRechecking(true)
    try {
      setRechecked(await recheck(read, unfinished, operationId))
    } catch {
      setRecoveryError('Could not check that signup. Try checking again; do not start another signup yet.')
    } finally {
      setRechecking(false)
    }
  }

  function resume(op: Rechecked) {
    try {
      rememberOperation(sessionStorage, key, op)
    } catch {
      setRecoveryError('Enable session storage to resume this operation.')
      return
    }
    setOperation({ operationId: op.operationId, handle: op.handle })
    setResult(op)
    setMissing(false)
    setError('')
  }

  async function check(saved: Operation, signal?: AbortSignal) {
    setBusy(true)
    setMissing(false)
    setError('')
    try {
      const current = await ownerCall<Provisioning>(owner, 'vlpds.agent.getProvisioningStatus', {
        params: { operationId: saved.operationId }, signal,
      })
      if (signal?.aborted) return
      if (current.operationId !== saved.operationId || current.handle !== saved.handle.trim().toLowerCase())
        throw new Error('Saved signup did not match the status response')
      setResult(current)
      return current
    } catch (cause) {
      if (signal?.aborted) return
      setResult(undefined)
      if (cause instanceof XrpcError && cause.error === 'AgentReservationNotFound') setMissing(true)
      else setError('Could not check provisioning status. Try checking again.')
    } finally {
      if (!signal?.aborted) setBusy(false)
    }
  }

  useEffect(() => {
    const saved = loadOperation(key)
    if (!saved) return
    const controller = new AbortController()
    void check(saved, controller.signal)
    return () => controller.abort()
  }, [key])

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (busy || differentHandle || (operation && result?.status !== 'reserved' && !missing)) return
    const form = event.currentTarget
    const fields = new FormData(form)
    const handle = String(fields.get('handle') ?? '').trim()
    const saved = operation && (!missing || operation.handle === handle)
      ? operation
      : { operationId: crypto.randomUUID().replace(/-/g, ''), handle }
    try {
      sessionStorage.setItem(key, JSON.stringify(saved))
    } catch {
      setError('Enable session storage so this operation can be recovered after reload.')
      form.reset()
      return
    }
    setOperation(saved)
    setResult(undefined)
    setMissing(false)
    setError('')
    setBusy(true)

    // The declaration covers this submission only: never saved, and unticked again on the next form.
    const declare = canDeclare && fields.get('declare') === 'on'
    setUnlinked(declare ? undefined : saved.operationId)
    const body = {
      ...saved, email: String(fields.get('email') ?? '').trim(), password: String(fields.get('password') ?? ''),
      ...(declare && { declarePrincipal: owner }),
    }
    form.reset()
    try {
      setResult(await ownerCall<Provisioning>(owner, 'vlpds.agent.provision', { body }))
    } catch (cause) {
      const current = await check(saved)
      if (current?.status === 'ready') return
      if (cause instanceof XrpcError && cause.error === 'AgentQuotaExceeded') {
        setError('You’ve reached the limit of 10 agent provisioning slots for this account.')
        return
      }
      setError(cause instanceof XrpcError && cause.status < 500
        ? `Signup was refused (${cause.error}). Check the signup details and operation status.`
        : 'Signup response was interrupted. Check this operation before retrying.')
    } finally {
      setBusy(false)
    }
  }

  const returnPort = returnTo?.port
  const returnState = returnTo?.state
  const readyDid = !differentHandle && result?.status === 'ready' && result.handle === suggestedHandle ? result.did : undefined
  let setupUrl: string | undefined
  if (returnPort && returnState && readyDid && /^did:plc:[a-z2-7]{24}$/.test(readyDid)) {
    const url = new URL(`http://127.0.0.1:${returnPort}/provisioned`)
    url.search = new URLSearchParams({ state: returnState, agent: readyDid, owner }).toString()
    setupUrl = url.href
  }
  useEffect(() => {
    if (setupUrl) window.location.assign(setupUrl)
  }, [setupUrl])

  const canDeclare = !!linking && /^did:plc:[a-z2-7]{24}$/.test(owner)
  const ownerHandle = getSession()?.handle
  const canSubmit = !differentHandle && (!operation || missing || result?.status === 'reserved')
  return (
    <Panel title="Create agent" desc="Create a separate account for your agent. The server handles the invite automatically.">
      {error && <Notice kind="err">{error}</Notice>}
      {differentHandle && operation && (
        <Notice kind="warn">
          This link requests <strong>{suggestedHandle}</strong>. The saved signup and status below belong to <strong>{operation.handle}</strong>.
          {result?.status !== 'ready' && !missing && <> Check the saved signup in <a href="/account">your account</a> before starting another.</>}
        </Notice>
      )}
      {operation && (
        <p role="status">
          {busy ? 'Checking agent provisioning…'
            : result?.status === 'ready' ? 'Agent account ready.'
            : result?.status === 'needsReconciliation' ? 'Signup needs reconciliation. Check status before taking further action.'
            : result?.status === 'pending' ? 'Signup is pending. Check status to resume.'
            : result?.status === 'reserved' ? 'The operation is reserved. You can retry signup.'
            : missing ? 'No reservation was found. You can submit signup again.'
            : 'The saved operation is awaiting a status check.'}
        </p>
      )}
      {result?.status === 'ready' && result.did && (
        <p>Agent DID <CopyText text={result.did} /> {setupUrl
          ? <a href={setupUrl} rel="noreferrer">Continue to owner linking</a>
          : !canDeclare && 'Sign in as the agent to complete its declaration, and approve the matching owner endorsement.'}</p>
      )}
      {canDeclare && operation && result?.status === 'ready' && result.did && (
        <AgentLink key={result.did} owner={owner} agent={result.did} unlinked={unlinked === operation.operationId}
          api={(method, options) => ownerCall(owner, method, options)} />
      )}
      {((result?.status === 'ready' && !setupUrl) || (differentHandle && missing)) && (
        <button type="button" className="btn" onClick={() => {
          sessionStorage.removeItem(key)
          setOperation(null)
          setMissing(false)
          setResult(undefined)
          setError('')
        }}>{differentHandle ? `Start signup for ${suggestedHandle}` : 'Create another agent'}</button>
      )}
      {operation && result?.status !== 'ready' && (
        <button type="button" className="btn" disabled={busy} onClick={() => void check(operation)}>Check status</button>
      )}
      {!operation && (
        <HireRecovery operations={unfinished} selected={selected} rechecked={rechecked} checking={rechecking}
          error={recoveryError} typedHandle={typedHandle} onSelect={id => void recheckSelected(id)} onResume={resume} />
      )}
      {canSubmit && (
        <form key={operation?.operationId ?? 'new'} onSubmit={submit} autoComplete="off">
          <Field label="Agent handle">
            <input name="handle" required defaultValue={operation?.handle ?? suggestedHandle} readOnly={result?.status === 'reserved'}
              onInput={event => setTypedHandle(event.currentTarget.value)} />
          </Field>
          <Field label="Agent email">
            <input name="email" type="email" required />
          </Field>
          <Field label="Agent password">
            <input name="password" type="password" autoComplete="new-password" required />
          </Field>
          {canDeclare && (
            <>
              <label className="row">
                <input name="declare" type="checkbox" />
                Declare me as this agent’s owner
              </label>
              <p className="small muted">
                Publishes {ownerHandle && <><b>@{ownerHandle}</b> </>}<span className="mono break">{owner}</span> as the owner in the agent’s identity.
                This is public and permanent: changing it later doesn’t remove it from the identity’s history. After the account is created, you confirm its DID to finish linking.
              </p>
            </>
          )}
          <button type="submit" className="btn primary" disabled={busy}>{operation ? 'Retry signup' : 'Create agent'}</button>
        </form>
      )}
    </Panel>
  )
}

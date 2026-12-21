import { useEffect, useState } from 'react'
import { Field, Loading, Notice, Panel } from '../../components/ui'
import { useLoad } from '../../lib/hooks'
import { call, getSession } from '../../lib/xrpc'
import { accountId, currentMembers, buildHirePreview, type HirePlan, type ProvisioningQuota, type VaultPlan } from '../../lib/hirePreview'
import { parseUnfinished, type Rechecked } from '../../lib/hireRecovery'
import { HirePreview } from './HirePreview'
import type { SessionInfo } from './Overview'

// Never refresh a token, retry a signup, or transfer a request to a different session.
async function read<T>(owner: string, method: string, params?: Record<string, string>) {
  const session = getSession()
  if (session?.did !== owner) throw new Error('Owner changed')
  const data = await call<T>(method, { method: 'GET', params, auth: `Bearer ${session.accessJwt}` })
  if (getSession() !== session) throw new Error('Session changed')
  return data
}

async function recovery(owner: string) {
  const data = await read<{ operations: unknown[] }>(owner, 'vlpds.agent.listUnfinishedProvisioning')
  const rows = parseUnfinished(data)
  if (!Array.isArray(data.operations) || rows.length !== data.operations.length ||
      new Set(rows.map(row => row.operationId)).size !== rows.length) throw new Error('Incomplete list')
  for (const row of rows) accountId(row.handle)
  return rows
}

type Reference = { operationId: string; handle?: string }
const validId = /^[A-Za-z0-9]{1,64}$/

function savedReference(owner: string): Reference | undefined {
  try {
    const saved = JSON.parse(sessionStorage.getItem('vlpds.agent.provision.' + owner) ?? 'null')
    if (typeof saved?.operationId === 'string' && validId.test(saved.operationId))
      return { operationId: saved.operationId, handle: accountId(saved.handle.trim().toLowerCase()) }
  } catch { /* A bad local reference never replaces server discovery. */ }
}

function Checklist({ owner, reference, resume }: { owner: string; reference: Reference; resume?: string }) {
  const { operationId, handle } = reference
  const status = useLoad(async () => {
    const row = await read<Rechecked>(owner, 'vlpds.agent.getProvisioningStatus', { operationId })
    if (row.operationId !== operationId || (handle && row.handle !== handle) ||
        !['reserved', 'pending', 'needsReconciliation', 'ready'].includes(row.status) ||
        (row.status === 'ready' && !/^did:plc:[a-z2-7]{24}$/.test(row.did ?? '')))
      throw new Error('Unexpected status')
    accountId(row.handle)
    return row
  }, [owner, operationId, handle])
  const row = status.loading || status.error ? undefined : status.data
  return <>
    <h3>Setup checklist · {operationId}</h3>
    <ul aria-live="polite">
      <li>PDS account — {row ? <>{row.handle} · {row.status}{row.status === 'ready' && <> · {row.did}</>}</> :
        status.loading ? 'Checking…' : 'Unknown. Check the owner and operation ID.'}</li>
      <li>Owner binding — Unknown until verified</li>
      <li>Host — Unknown until verified</li>
      <li>Vault access — Unknown until verified separately for each vault</li>
    </ul>
    {resume && row && row.handle === handle && <p><a href={resume}>Open saved signup</a></p>}
    <p>Only the PDS account is checked here. Keep this ID to resume. Do not repeat an interrupted signup.</p>
    <button type="button" className="btn" disabled={status.loading} onClick={status.reload}>Check status</button>
  </>
}

export function HireReview({ owner, query }: { owner: string; query: URLSearchParams }) {
  const session = useLoad(() => read<SessionInfo>(owner, 'com.atproto.server.getSession'), [owner])
  const requested = query.get('owner')
  const account = session.data
  if (session.loading) return <Loading />
  if (session.error || !account?.active || account.did !== owner || query.getAll('owner').length > 1 ||
      (requested !== null && requested !== owner && requested.toLowerCase() !== account.handle.toLowerCase()))
    return <Notice kind="warn">Sign in with the active owner account for this review.</Notice>
  // Old setup links land on review first. Forward only a validated, owner-bound
  // handoff, and only after an explicit navigation to the separate signup page.
  const suggested = query.getAll('handle').length === 1 ? query.get('handle')! : ''
  let signup: string | undefined
  if (requested && suggested.length <= 253 && /^[a-z0-9.-]+$/.test(suggested)) {
    const params = new URLSearchParams({ owner, handle: suggested })
    const port = query.get('returnPort') ?? ''
    const state = query.get('state') ?? ''
    if (query.getAll('returnPort').length === 1 && query.getAll('state').length === 1 &&
        /^[1-9][0-9]{0,4}$/.test(port) && Number(port) <= 65535 && /^[a-f0-9]{64}$/.test(state)) {
      params.set('returnPort', port)
      params.set('state', state)
    }
    signup = '/account/agents/signup?' + params
  }
  return <Draft owner={owner} suggested={suggested} signup={signup} />
}

function Draft({ owner, suggested, signup }: { owner: string; suggested: string; signup?: string }) {
  const list = useLoad(() => recovery(owner), [owner])
  const quota = useLoad(() => read<ProvisioningQuota>(owner, 'vlpds.agent.getProvisioningQuota'), [owner])
  const [saved] = useState(() => savedReference(owner))
  const [selected, select] = useState(saved)
  const [id, setId] = useState('')
  // Editing and then restoring a value cannot restore an earlier callback.
  const [edited, setEdited] = useState(false)
  const [kind, setKind] = useState<HirePlan['identity']['kind']>('new')
  const [target, setTarget] = useState(suggested.length <= 253 ? suggested : '')
  const [fields, setFields] = useState({ role: '', host: '', incrementalCost: '', costCentre: '' })
  const [drafts, setDrafts] = useState<{ key: string; title: string; id: string; members: string; confirmedEmpty: boolean }[]>([])
  const [revision, refresh] = useState(0)
  useEffect(() => {
    function reload() {
      list.reload()
      quota.reload()
      refresh(n => n + 1)
    }
    window.addEventListener('focus', reload)
    return () => window.removeEventListener('focus', reload)
  }, [list.reload, quota.reload])

  const rows = list.error || list.loading ? undefined : list.data
  const capacity = quota.error || quota.loading ? null : quota.data
  let preview
  try {
    const vaults: VaultPlan[] = drafts.map(({ id, title, members, confirmedEmpty }) => ({
      id, title,
      current: currentMembers(members, confirmedEmpty),
      requested: [{ id: target }],
    }))
    preview = buildHirePreview({
      identity: kind === 'new' ? { kind, handle: target } : kind === 'manual' ?
        { kind, participant: { id: target } } : { kind, did: target },
      role: fields.role || 'Unspecified', host: fields.host || 'Unspecified',
      budget: { incrementalCost: fields.incrementalCost || 'Unknown', costCentre: fields.costCentre || 'Unspecified' },
      stopOwner: { id: owner }, vaults,
    }, capacity, !rows || rows.length > 0 || !!selected)
  } catch { /* Never retain a previous valid draft after an invalid edit. */ }

  const legacy = !edited && target === suggested ? signup : undefined
  const handoff = kind === 'new' && preview
    ? legacy ?? '/account/agents/signup?' + new URLSearchParams({ owner, handle: target })
    : undefined
  return <div style={{ overflowWrap: 'anywhere' }}>
    <Panel title="Resume a signup" desc="Check earlier operations before planning another account.">
      {list.loading ? <Loading /> : !rows ? <Notice kind="warn">Recovery unavailable. Pause new signups.</Notice> :
        rows.length === 0 ? <p>No unfinished signups found.</p> :
        rows.map(op => <p key={op.operationId}>
          {op.handle} · {op.status} · {op.operationId}{' '}
          <button className="btn" type="button" onClick={() => { select(op); refresh(n => n + 1) }}>Review operation</button>
        </p>)}
      <Field label="Operation ID"><input value={id} maxLength={64} onChange={e => setId(e.target.value)} /></Field>
      <button className="btn" type="button" disabled={!validId.test(id)}
        onClick={() => {
          select(rows?.find(op => op.operationId === id) ?? { operationId: id })
          refresh(n => n + 1)
        }}>Resume checklist</button>
      {selected && <Checklist key={JSON.stringify([selected, revision])} owner={owner} reference={selected}
        resume={saved?.operationId === selected.operationId && saved.handle === target ? handoff : undefined} />}
    </Panel>
    <Panel title="Review a hire" desc="This draft stays in this tab until you leave. It creates no accounts or grants.">
      <p>Owner and stop contact · {owner}</p>
      <Field label="Identity"><select value={kind} onChange={e => {
        setEdited(true)
        setKind(e.target.value as typeof kind)
        setTarget('')
      }}>
        <option value="new">New agent</option><option value="reused">Existing agent</option><option value="manual">Manual coworker</option>
      </select></Field>
      <Field label={kind === 'new' ? 'Proposed handle' : kind === 'reused' ? 'Agent DID' : 'Coworker DID or handle'}>
        <input maxLength={253} value={target} onChange={e => { setEdited(true); setTarget(e.target.value) }} />
      </Field>
      {([['role', 'Role'], ['host', 'Host'], ['incrementalCost', 'Incremental cost'], ['costCentre', 'Cost centre']] as const)
        .map(([key, label]) => <Field key={key} label={label}><input maxLength={160} value={fields[key]}
          onChange={e => { setEdited(true); setFields({ ...fields, [key]: e.target.value }) }} /></Field>)}
      <h3>Proposed vault access</h3>
      <p>Each vault would add the identity above. Verify the current members independently before approval.</p>
      {drafts.map((draft, i) => <section key={draft.key}>
        <h4>Vault {i + 1}</h4>
        {([['title', 'Vault name'], ['id', 'Vault ID'], ['members', 'Current DIDs or handles, separated by commas']] as const)
          .map(([key, label]) => <Field key={key} label={label}>
            <input maxLength={key === 'members' ? 8192 : key === 'id' ? 512 : 160} value={draft[key]}
              onChange={e => setDrafts(drafts.map(row => row === draft ? { ...row, [key]: e.target.value, confirmedEmpty: false } : row))} />
          </Field>)}
        {!draft.members.trim() && <label>
          <input type="checkbox" checked={draft.confirmedEmpty}
            onChange={e => setDrafts(drafts.map(row => row === draft ? { ...row, confirmedEmpty: e.target.checked } : row))} />
          I confirmed vault {i + 1} has no current members
        </label>}
        <button type="button" className="btn" onClick={() => setDrafts(drafts.filter(row => row !== draft))}>Remove vault {i + 1}</button>
      </section>)}
      <button type="button" className="btn" disabled={drafts.length >= 32}
        onClick={() => {
          setEdited(true)
          setDrafts([...drafts, { key: crypto.randomUUID(), title: '', id: '', members: '', confirmedEmpty: false }])
        }}>Add vault</button>
      <button type="button" className="btn" onClick={() => { list.reload(); quota.reload(); refresh(n => n + 1) }}>Refresh recovery and capacity</button>
    </Panel>
    {preview ? <HirePreview preview={preview} /> : <Notice kind="warn">Enter a valid identity and enter current members or confirm an empty list for each vault. Check for invalid or repeated IDs.</Notice>}
    {preview && <Panel title="Next steps">
      {kind === 'manual' ? <p>Ask the coworker to confirm their existing account. Review each proposed vault invitation separately.</p>
        : kind === 'reused' ? <p>Verify the existing agent’s DID and owner binding before setting up its host or approving vault access.</p>
        : handoff && preview.identity.signup ? <>
          <p>Continue with {target} on the signup page. Only the owner and handle carry over from this draft.
            Keep the operation ID to check progress here.</p>
          {edited && signup && <p>This edited draft will not return to the original setup client.</p>}
          <a href={handoff}>Continue to separate signup</a>
        </> : <p>Check recovery and capacity above before starting a new signup. Refresh after resolving any earlier operation.</p>}
    </Panel>}
  </div>
}

import { useEffect, useRef, useState, type FormEvent } from 'react'
import { ErrorNotice, Loading, Panel } from '../../components/ui'
import { useLoad, useSession } from '../../lib/hooks'
import { Link, navigate } from '../../lib/router'
import { acall, XrpcError } from '../../lib/xrpc'
import { ACCOUNT_CALLBACK_PATH, beginSignIn, forgetAll, OAuthSession } from '../../lib/oauth'
import { groupChatOAuthReady } from '../../lib/spaces'
import './group-chat.css'

type Room = { id: string; title: string; owner?: string; hasHumanInvitees?: boolean }
type SetupDraft = { title: string; agents: string[]; spaceKey: string; space?: string; spaceCreated: boolean; membershipSubmitted: boolean; membersAdded: boolean; ownerChatReady: boolean; canAuthorizeOwnerChat?: boolean; approvedAgents?: string[] }
type Message = { authorDid: string; authorHandle?: string; messageId: string; cid: string; text: string; committedAt?: string }
type History = { messages: Message[]; resumeCursor: string }
const HISTORY_RENDER_PAGE = 50
const HISTORY_REFRESH_MS = 5000

export function GroupChat({ room, setup }: { room?: string; setup?: string }) {
  const catalog = useLoad<{ rooms: Room[]; setupDrafts?: Record<string, SetupDraft>; mcpResource?: string; humanInvitations?: boolean }>(() => acall('vlpds.groupChat.listRooms'), [room])
  const rooms = catalog.error ? undefined : catalog.data?.rooms
  const selected = rooms?.find((entry) => entry.id === room)
  const drafts = catalog.error ? undefined : catalog.data?.setupDrafts
  const review = setup && drafts && Object.prototype.hasOwnProperty.call(drafts, setup) ? drafts[setup] : undefined
  return (
    <>
      <Panel title="Group chat">
        <ErrorNotice error={catalog.error} />
        {!catalog.data && !catalog.error && <Loading />}
        {rooms?.length === 0 && (
          <>
            <p>No private rooms are available for this account.</p>
            {drafts && !setup && !room && (
              <a className="btn primary" href="#room-setup">
                {Object.keys(drafts).length ? 'Go to room setup' : 'Create a private room'}
              </a>
            )}
          </>
        )}
        {room && drafts && <Link to="/account/group-chat">Back to rooms</Link>}
        {!!rooms?.length && (
          <ul className="group-chat-rooms">
            {rooms.map((entry) => (
              <li key={entry.id}>
                <Link to={`/account/group-chat/${entry.id}`} aria-current={entry.id === room ? 'page' : undefined}>{entry.title}</Link>
              </li>
            ))}
          </ul>
        )}
      </Panel>
      {drafts && !setup && !room && (
        <div id="room-setup"><RoomSetup drafts={drafts} reload={catalog.reload} humanInvitations={catalog.data?.humanInvitations} /></div>
      )}
      {setup && catalog.data && !catalog.error && (
        review ? (
          <RoomConsent key={setup} operation={setup} draft={review} mcpResource={catalog.data.mcpResource} reload={catalog.reload} />
        ) : (
          <Panel title="Room setup unavailable">
            <Link to="/account/group-chat">Back to group chat</Link>
          </Panel>
        )
      )}
      {room && rooms && (
        selected ? <Thread key={selected.id} room={selected} /> : <Panel title="Room unavailable"><p>This account cannot open that private thread.</p></Panel>
      )}
    </>
  )
}

function invitationPath(owner: string, operation: string) {
  return `/account/group-chat/invite/${encodeURIComponent(owner)}/${encodeURIComponent(operation)}`
}

export function RoomInvitation({ owner, operation }: { owner: string; operation: string }) {
  const invitation = { owner, operationId: operation }
  const lookup = useLoad<{ title: string; space: string; chatReady: boolean }>(
    () => acall('vlpds.groupChat.getRoomInvitation', { params: invitation }), [owner, operation])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>()
  if (!lookup.error && lookup.data?.chatReady) return <Thread room={{ id: operation, owner, title: lookup.data.title }} />
  return <Panel title="Room invitation">
    <ErrorNotice error={lookup.error ?? error} />
    {lookup.loading && <Loading />}
    {!lookup.error && lookup.data && <>
      <p>{lookup.data.title}</p>
      <button type="button" className="btn primary" disabled={busy} onClick={async () => {
        setBusy(true)
        setError(undefined)
        try {
          const { authorizationUrl, state } = await acall<{ authorizationUrl: string; state: string }>(
            'vlpds.groupChat.beginInviteeChat', { body: invitation })
          sessionStorage.setItem(`group-chat-invite:${state}`, owner)
          location.assign(authorizationUrl)
        } catch (cause) {
          setError(cause)
          setBusy(false)
        }
      }}>Authorize chat access</button>
    </>}
    <Link to="/account/group-chat">Back to group chat</Link>
  </Panel>
}

export function OwnerChatConsentCallback({ operation }: { operation: string }) {
  const started = useRef(false)
  const [error, setError] = useState<unknown>()
  const [inviteOwner] = useState(() => {
    const state = new URLSearchParams(location.hash.slice(1)).get('state')
    return state ? sessionStorage.getItem(`group-chat-invite:${state}`) : null
  })
  const back = inviteOwner ? invitationPath(inviteOwner, operation) : `/account/group-chat/setup/${operation}`
  useEffect(() => {
    if (started.current) return
    started.current = true
    const params = new URLSearchParams(location.hash.slice(1))
    history.replaceState(null, '', location.pathname)
    const code = params.get('code')
    const state = params.get('state')
    const issuer = params.get('iss')
    if (!code || !state || !issuer) {
      setError(new Error('Chat consent did not complete. Return to room setup to try again.'))
      return
    }
    if (inviteOwner) sessionStorage.removeItem(`group-chat-invite:${state}`)
    const method = inviteOwner ? 'vlpds.groupChat.finishInviteeChat' : 'vlpds.groupChat.finishOwnerChat'
    const body = inviteOwner
      ? { invitation: { owner: inviteOwner, operationId: operation }, code, state, issuer }
      : { operationId: operation, code, state, issuer }
    void acall(method, { body }).then(() => navigate(back, { replace: true }), setError)
  }, [operation, back, inviteOwner])
  return <Panel title={inviteOwner ? 'Authorize chat access' : 'Authorize owner chat'}>
    {error ? <><ErrorNotice error={error} /><Link to={back}>Return to room setup</Link></> : <Loading />}
  </Panel>
}

function RoomConsent({ operation, draft, mcpResource, reload }: { operation: string; draft: SetupDraft; mcpResource?: string; reload: () => void }) {
  const [copied, setCopied] = useState(false)
  const { did } = useSession()!
  const phase = draft.spaceCreated ? 'update' : 'create'
  const name = `group-chat-${phase}-${operation}`
  const done = draft.membershipSubmitted
  const agentsApproved = draft.agents.every((did) => draft.approvedAgents?.includes(did))
  const authorizeLabel = draft.spaceCreated ? 'Authorize member access' : 'Authorize Space creation'
  const applyLabel = draft.spaceCreated ? 'Add agents' : 'Create private Space'
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>()
  const [approved, setApproved] = useState(false)
  const [checking, setChecking] = useState(true)

  useEffect(() => {
    let active = true
    void groupChatOAuthReady().then(() => OAuthSession.load(name, did, location.origin))
      .then((session) => { if (active) setApproved(Boolean(session)) })
      .catch((cause) => { if (active) setError(cause) })
      .finally(() => { if (active) setChecking(false) })
    return () => { active = false }
  }, [name, did])

  useEffect(() => {
    if (!draft.ownerChatReady || agentsApproved || busy) return
    const refreshApprovals = () => {
      if (document.visibilityState === 'visible' && navigator.onLine) reload()
    }
    window.addEventListener('focus', refreshApprovals)
    return () => window.removeEventListener('focus', refreshApprovals)
  }, [draft.ownerChatReady, agentsApproved, busy, reload])

  async function create() {
    if (busy || done) return
    setBusy(true)
    setError(undefined)
    try {
      const session = await OAuthSession.load(name, did, location.origin)
      if (!session) {
        const registration = location.protocol === 'https:'
          ? await acall<{ clientId: string; scope: string }>('vlpds.groupChat.registerRoomManagement', { body: { operationId: operation } })
          : undefined
        const scope = registration?.scope ?? `atproto space:com.example.mcpchat?authority=self&skey=${draft.spaceKey}&collection=com.example.mcpchat.message&manage=${phase}`
        await beginSignIn({ name, pds: location.origin, did, scope, callback: ACCOUNT_CALLBACK_PATH, exactLoopbackScope: true, registeredClientId: registration?.clientId,
          returnTo: `/account/group-chat/setup/${operation}` })
        return
      }
      await session.call(draft.spaceCreated ? 'vlpds.groupChat.approveRoomMembers' : 'vlpds.groupChat.createRoomSpace', {
        body: JSON.stringify({ operationId: operation }), type: 'application/json',
      })
      await forgetAll([name])
      setApproved(false)
      reload()
    } catch (cause) {
      setError(cause)
      reload()
    } finally {
      setBusy(false)
    }
  }

  async function authorizeChat() {
    setBusy(true)
    setError(undefined)
    try {
      const result = await acall<{ authorizationUrl: string }>('vlpds.groupChat.beginOwnerChat', { body: { operationId: operation } })
      location.assign(result.authorizationUrl)
    } catch (cause) {
      setError(cause)
      setBusy(false)
    }
  }

  return <Panel title="Review room setup">
    <p>{draft.title}</p>
    <ul aria-label="Requested agents">
      {draft.agents.map((did) => <li key={did}><code>{did}</code>
        {draft.ownerChatReady && (draft.approvedAgents?.includes(did) ? ' · Chat approved' : ' · Awaiting chat approval')}
      </li>)}
    </ul>
    <ErrorNotice error={error} />
    {draft.membersAdded && !draft.ownerChatReady && <p>The invited agents are Space members. Chat grants are still pending.</p>}
    {draft.ownerChatReady && <>
      <p>Owner chat access is approved.</p>
      {mcpResource && !agentsApproved && (
        <div className="group-chat-compose">
          {draft.space && <>
            <label htmlFor="room-consent-space">Space to select during consent</label>
            <input id="room-consent-space" value={draft.space} readOnly onFocus={(event) => event.target.select()} />
          </>}
          <label htmlFor="room-mcp-endpoint">MCP endpoint for invited agents</label>
          <input id="room-mcp-endpoint" value={mcpResource} readOnly onFocus={(event) => event.target.select()} />
          <button type="button" className="btn" onClick={async () => {
            try {
              const setupText = draft.space ? `MCP endpoint: ${mcpResource}\nSpace to select during consent: ${draft.space}` : mcpResource
              await navigator.clipboard.writeText(setupText)
              setCopied(true)
            } catch {
              document.getElementById('room-mcp-endpoint')?.focus()
            }
          }}>{draft.space ? 'Copy agent setup' : 'Copy MCP endpoint'}</button>
          {copied && <span role="status">{draft.space ? 'Endpoint and Space copied.' : 'Endpoint copied.'}</span>}
        </div>
      )}

      {agentsApproved ?
      <button type="button" className="btn primary" disabled={busy} onClick={async () => {
        setBusy(true)
        setError(undefined)
        try {
          await acall('vlpds.groupChat.activateRoom', { body: { operationId: operation } })
          navigate(`/account/group-chat/${operation}`, { replace: true })
        } catch (cause) {
          setError(cause)
          setBusy(false)
        }
      }}>Activate room</button> :
      <button type="button" className="btn" disabled={busy} onClick={reload}>Refresh approvals</button>}
    </>}
    {(draft.canAuthorizeOwnerChat ?? draft.membersAdded) && !draft.ownerChatReady && (
      <button type="button" className="btn primary" disabled={busy} onClick={authorizeChat}>Authorize owner chat</button>
    )}
    {done && !draft.membersAdded && <p>Membership was submitted. Review current access in <Link to="/account/spaces">Spaces</Link>.</p>}
    {draft.spaceCreated && !done && <p>Private Space created. Member access is still pending.</p>}
    {!done && (
      <button type="button" className="btn primary" disabled={busy || checking} onClick={create}>
        {approved ? applyLabel : authorizeLabel}
      </button>
    )}
    {approved && Boolean(error) && !done && (
      <button type="button" className="btn" disabled={busy} onClick={async () => {
        setBusy(true)
        try {
          await forgetAll([name])
          setApproved(false)
          setError(undefined)
        } catch (cause) {
          setError(cause)
        } finally {
          setBusy(false)
        }
      }}>Restart consent</button>
    )}
    <Link to="/account/group-chat">Back to group chat</Link>
  </Panel>
}

function setupStatus(draft: SetupDraft) {
  if (!draft.spaceCreated) return 'Awaiting Space consent'
  if (!draft.membersAdded && !draft.canAuthorizeOwnerChat) return 'Member access pending'
  if (!draft.ownerChatReady) return 'Authorize owner chat'
  const approved = draft.agents.filter((did) => draft.approvedAgents?.includes(did)).length
  if (approved === draft.agents.length) return 'Ready to activate'
  return `${approved} of ${draft.agents.length} agent approvals received`
}

function RoomSetup({ drafts, reload, humanInvitations }: {
  drafts: Record<string, SetupDraft>; reload: () => void; humanInvitations?: boolean
}) {
  const [title, setTitle] = useState('')
  const [humanDids, setHumanDids] = useState('')
  const [agentFields, setAgentFields] = useState(['', ''])
  const [selectedAgents, setSelectedAgents] = useState<string[]>([])
  const linkedAgents = useLoad<{ agents: { did: string; handle: string }[] }>(
    () => acall('vlpds.groupChat.listInviteableAgents'), [])
  const [pending, setPending] = useState<{ operationId: string; title: string; agents: string[]; humans: string[] }>()
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<unknown>()

  async function prepare(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (saving) return
    const agents = [...selectedAgents, ...agentFields.map((did) => did.trim()).filter(Boolean)].sort()
    if (agents.length < 1 || agents.length > 16) {
      setError(new Error('Select or enter between 1 and 16 agents.'))
      return
    }
    if (agents.some((did, index) => index > 0 && did === agents[index - 1])) {
      setError(new Error('Each agent can only be invited once. Remove the duplicate DID to continue.'))
      return
    }
    const humans = humanInvitations ? humanDids.split(/\s+/).filter(Boolean).sort() : []
    const sameRoster = (previous: string[], next: string[]) =>
      previous.length === next.length && previous.every((did, i) => did === next[i])
    const next = pending?.title === title.trim() && sameRoster(pending.agents, agents) && sameRoster(pending.humans, humans)
      ? pending : { operationId: crypto.randomUUID().replace(/-/g, ''), title: title.trim(), agents, humans }
    setPending(next)
    setSaving(true)
    setError(undefined)
    try {
      const { reviewPath } = await acall<{ reviewPath?: string }>('vlpds.groupChat.prepareRoom', { body: next })
      setTitle('')
      setHumanDids('')
      setAgentFields(['', ''])
      setSelectedAgents([])
      setPending(undefined)
      if (reviewPath === `/account/group-chat/setup/${next.operationId}`) navigate(reviewPath)
      else reload()
    } catch (cause) {
      setError(cause)
    } finally {
      setSaving(false)
    }
  }

  return (
    <Panel title="Prepare a private room">
      <ErrorNotice error={error} />
      <form className="group-chat-compose" onSubmit={prepare}>
        <label htmlFor="room-title">Room title</label>
        <input id="room-title" value={title} onChange={(event) => setTitle(event.target.value)} maxLength={128} required disabled={saving} />
        {!!linkedAgents.data?.agents.length && <fieldset>
          <legend>Agents linked to your account</legend>
          {linkedAgents.data.agents.map(({ did, handle }) => (
            <label key={did}>
              <input type="checkbox" checked={selectedAgents.includes(did)} disabled={saving} onChange={(event) => {
                setSelectedAgents((selection) => event.target.checked
                  ? [...selection, did] : selection.filter((agent) => agent !== did))
              }} />
              {handle || did}
            </label>
          ))}
        </fieldset>}
        {agentFields.map((did, index) => (
          <div key={index}>
            <label htmlFor={`room-agent-${index}`}>{['First agent DID', 'Second agent DID'][index] ?? `Agent ${index + 1} DID`}</label>
            <input id={`room-agent-${index}`} value={did} onChange={(event) => {
              setAgentFields((fields) => fields.map((field, i) => i === index ? event.target.value : field))
            }} maxLength={2048} required={index === 0 && selectedAgents.length === 0} disabled={saving} />
            {agentFields.length > 1 && <button type="button" className="btn" disabled={saving}
              aria-label={`Remove agent ${index + 1}`}
              onClick={() => setAgentFields((fields) => fields.filter((_, i) => i !== index))}>Remove</button>}
          </div>
        ))}
        {agentFields.length < 16 && <button type="button" className="btn" disabled={saving}
          onClick={() => setAgentFields((fields) => [...fields, ''])}>Add another agent</button>}
        {humanInvitations && <>
          <label htmlFor="room-human-dids">Human invitee DIDs (optional, one per line)</label>
          <textarea id="room-human-dids" value={humanDids} onChange={(event) => setHumanDids(event.target.value)}
            maxLength={30735} disabled={saving} />
        </>}
        <button type="submit" className="btn primary" disabled={saving}>Save room setup</button>
      </form>
      {!!Object.keys(drafts).length && <ul aria-label="Room setup drafts">
        {Object.entries(drafts).map(([id, draft]) => (
          <li key={id}>
            <Link to={`/account/group-chat/setup/${id}`}>{draft.title}</Link>
            {' · ' + setupStatus(draft)}
          </li>
        ))}
      </ul>}
    </Panel>
  )
}

function HumanInviteLink({ operation }: { operation: string }) {
  const { did } = useSession()!
  const [copied, setCopied] = useState(false)
  const url = location.origin + invitationPath(did, operation)
  return <div className="group-chat-compose">
    <label htmlFor="human-invitation-link">Human invitation link</label>
    <input id="human-invitation-link" value={url} readOnly onFocus={(event) => event.target.select()} />
    <button type="button" className="btn" onClick={async () => {
      try {
        await navigator.clipboard.writeText(url)
        setCopied(true)
      } catch {
        document.getElementById('human-invitation-link')?.focus()
      }
    }}>Copy invitation link</button>
    {copied && <span role="status">Invitation link copied.</span>}
  </div>
}

function Thread({ room }: { room: Room }) {
  const [revision, setRevision] = useState(0)
  const checkpoint = useRef<History | undefined>(undefined)
  const requestNumber = useRef(0)
  const [shown, setShown] = useState(HISTORY_RENDER_PAGE)
  const history = useLoad<History>(async () => {
    const request = ++requestNumber.current
    let previous = checkpoint.current
    const load = (resumeCursor: string) =>
      // Keep the empty checkpoint in the query to opt in on the first request.
      acall<History>('vlpds.groupChat.getHistory', { params: { room: room.id, owner: room.owner, resumeCursor: [resumeCursor] } })
    let page: History
    try {
      page = await load(previous?.resumeCursor ?? '')
    } catch (cause) {
      if (!(cause instanceof XrpcError) || cause.error !== 'HistoryResyncRequired') throw cause
      previous = undefined
      page = await load('')
    }
    const merged = new Map<string, Message>()
    for (const message of [...(previous?.messages ?? []), ...page.messages]) {
      merged.set(`${message.authorDid}/${message.messageId}`, message)
    }
    const messages = [...merged.values()].sort((a, b) => {
      const left = [a.committedAt ?? '', a.authorDid, a.messageId]
      const right = [b.committedAt ?? '', b.authorDid, b.messageId]
      for (let i = 0; i < left.length; i++) {
        if (left[i] !== right[i]) return left[i] < right[i] ? -1 : 1
      }
      return 0
    })
    const updated = { messages, resumeCursor: page.resumeCursor }
    if (request === requestNumber.current) checkpoint.current = updated
    return updated
  }, [room.id, room.owner, revision])
  const messages = history.data?.messages ?? []
  const { loading: historyLoading, reload: reloadHistory } = history

  useEffect(() => {
    if (historyLoading) return
    const refresh = () => {
      if (document.visibilityState === 'visible' && navigator.onLine) reloadHistory()
    }
    const timer = window.setInterval(refresh, HISTORY_REFRESH_MS)
    document.addEventListener('visibilitychange', refresh)
    return () => {
      window.clearInterval(timer)
      document.removeEventListener('visibilitychange', refresh)
    }
  }, [historyLoading, reloadHistory])

  const [text, setText] = useState('')
  const [retry, setRetry] = useState<{ messageId: string; text: string }>()
  const [sending, setSending] = useState(false)
  const [error, setError] = useState<unknown>()

  useEffect(() => {
    const refresh = () => setRevision((current) => current + 1)
    window.addEventListener('online', refresh)
    return () => window.removeEventListener('online', refresh)
  }, [])

  async function send(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (sending || !text.trim()) return
    const pending = retry?.text === text ? retry : { text, messageId: crypto.randomUUID().replace(/-/g, '') }
    setRetry(pending)
    setSending(true)
    setError(undefined)
    try {
      await acall('vlpds.groupChat.send', { body: { room: room.id, owner: room.owner, ...pending } })
      setText('')
      setRetry(undefined)
      setRevision((current) => current + 1)
    } catch (cause) {
      setError(cause)
      setRevision((current) => current + 1)
    } finally {
      setSending(false)
    }
  }

  return (
    <Panel title={room.title} actions={<button type="button" className="btn" disabled={history.loading} onClick={() => setRevision((current) => current + 1)}>
      {history.loading ? 'Loading history…' : history.error ? 'Retry loading history' : 'Refresh history'}
    </button>}>
      {room.hasHumanInvitees && <HumanInviteLink operation={room.id} />}
      <ErrorNotice error={history.error} />
      <ErrorNotice error={error} />
      {!history.data && !history.error && <Loading />}
      {!history.error && history.data && messages.length === 0 && <p>No messages yet.</p>}
      {history.data && !history.error && (
        <>
          <ul className="group-chat-messages" aria-label="Messages">
            {messages.slice(-shown).map((message) => (
              <li key={`${message.authorDid}/${message.messageId}`}>
                {message.authorHandle ? (
                  <details className="group-chat-author">
                    <summary title={message.authorDid}>{message.authorHandle}</summary>
                    <code>{message.authorDid}</code>
                  </details>
                ) : <strong title={message.authorDid}>{message.authorDid}</strong>}
                <p>{message.text}</p>
              </li>
            ))}
          </ul>
          {messages.length > shown && <button type="button" className="btn" onClick={() => setShown((count) => count + HISTORY_RENDER_PAGE)}>
            Show older messages
          </button>}
          <form className="group-chat-compose" onSubmit={send}>
            <label htmlFor="group-message">Message</label>
            <textarea id="group-message" value={text} onChange={(event) => setText(event.target.value)} maxLength={4096} disabled={sending} required />
            <button type="submit" className="btn primary" disabled={sending || !text.trim()}>{retry?.text === text && error ? 'Retry send' : 'Send'}</button>
          </form>
        </>
      )}
    </Panel>
  )
}

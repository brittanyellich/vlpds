import { useState, type FormEvent } from 'react'
import { ErrorNotice, Loading, Panel } from '../../components/ui'
import { useLoad } from '../../lib/hooks'
import { Link } from '../../lib/router'
import { acall } from '../../lib/xrpc'
import './group-chat.css'

type Room = { id: string; title: string }
type Message = { authorDid: string; authorHandle?: string; messageId: string; cid: string; text: string }
type History = { messages: Message[]; nextCursor?: string }

export function GroupChat({ room }: { room?: string }) {
  const catalog = useLoad<{ rooms: Room[] }>(() => acall('vlpds.groupChat.listRooms'), [room])
  const rooms = catalog.error ? undefined : catalog.data?.rooms
  const selected = rooms?.find((entry) => entry.id === room)
  return (
    <>
      <Panel title="Group chat">
        <ErrorNotice error={catalog.error} />
        {!catalog.data && !catalog.error && <Loading />}
        {rooms?.length === 0 && <p>No private rooms are available for this account.</p>}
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
      {room && rooms && (
        selected ? <Thread key={selected.id} room={selected} /> : <Panel title="Room unavailable"><p>This account cannot open that private thread.</p></Panel>
      )}
    </>
  )
}

function Thread({ room }: { room: Room }) {
  const [revision, setRevision] = useState(0)
  const history = useLoad<History>(() => acall('vlpds.groupChat.getHistory', { params: { room: room.id } }), [room.id, revision])
  const [text, setText] = useState('')
  const [retry, setRetry] = useState<{ messageId: string; text: string }>()
  const [sending, setSending] = useState(false)
  const [error, setError] = useState<unknown>()

  async function send(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (sending || !text.trim()) return
    const pending = retry?.text === text ? retry : { text, messageId: crypto.randomUUID().replace(/-/g, '') }
    setRetry(pending)
    setSending(true)
    setError(undefined)
    try {
      await acall('vlpds.groupChat.send', { body: { room: room.id, ...pending } })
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
    <Panel title={room.title} actions={<button type="button" className="btn" onClick={() => setRevision((current) => current + 1)}>Refresh history</button>}>
      <ErrorNotice error={history.error} />
      <ErrorNotice error={error} />
      {!history.data && !history.error && <Loading />}
      {!history.error && history.data?.messages.length === 0 && <p>No messages yet.</p>}
      {history.data && !history.error && (
        <>
          <ul className="group-chat-messages" aria-label="Messages">
            {history.data.messages.map((message) => (
              <li key={`${message.authorDid}/${message.messageId}`}>
                <strong title={message.authorDid}>{message.authorHandle ?? message.authorDid}</strong>
                <p>{message.text}</p>
              </li>
            ))}
          </ul>
          <form className="group-chat-compose" onSubmit={send}>
            <label htmlFor="group-message">Message</label>
            <textarea id="group-message" value={text} onChange={(event) => setText(event.target.value)} maxLength={4096} disabled={sending} required />
            <button type="submit" className="btn primary" disabled={sending || !text.trim()}>Send</button>
          </form>
        </>
      )}
    </Panel>
  )
}

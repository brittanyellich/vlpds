// Endorsement rows. Plain createElement keeps them renderable under the
// `node --test` suite. Each row has its own button; there is no bulk action.
import { createElement as h } from 'react'
import type { Entry, EntryStatus } from '../../lib/endorsements'

export function statusText(status: EntryStatus): { kind: 'ok' | 'warn' | 'bad' | 'idle'; text: string } {
  switch (status) {
    case 'paired':
      return { kind: 'ok', text: 'Paired: you endorse it and it declares you' }
    case 'stale':
      return { kind: 'warn', text: 'Stale: the agent no longer declares you' }
    case 'unavailable':
      return { kind: 'idle', text: 'Could not check the agent’s identity' }
    case 'malformed':
      return { kind: 'bad', text: 'Not a valid endorsement record' }
  }
}

export const UNCONFIRMED_HANDLE = 'Not confirmed by the agent’s DID document'

export type Candidate = { did: string; handle?: string; declares: boolean }

function who(did: string, handle?: string) {
  return h('span', { className: 'row' }, handle && h('b', null, `@${handle}`), h('span', { className: 'mono break' }, did))
}

export function EndorsementList({ entries, onRemove, busy }: { entries: Entry[]; onRemove: (rkey: string) => void; busy?: boolean }) {
  if (!entries.length) return h('p', { className: 'muted' }, 'You have not endorsed any agents.')
  return h('ul', { className: 'endorsements' }, entries.map(entry => {
    const s = statusText(entry.status)
    return h('li', { key: entry.rkey },
      who(entry.did ?? entry.rkey, entry.handle), ' ',
      h('span', { className: `status ${s.kind}` }, s.text), ' ',
      h('button', { type: 'button', className: 'btn sm', disabled: busy, onClick: () => onRemove(entry.rkey) }, 'Remove'))
  }))
}

/** Looked-up agents that are not endorsed yet. Unverified by definition. */
export function CandidateList({ candidates, onEndorse, busy }: { candidates: Candidate[]; onEndorse: (did: string) => void; busy?: boolean }) {
  if (!candidates.length) return null
  return h('ul', { className: 'endorsement-candidates' }, candidates.map(c =>
    h('li', { key: c.did },
      who(c.did, c.handle), ' ',
      c.declares
        ? [h('span', { key: 'l', className: 'status warn' }, 'Claims to be your agent'), ' ',
            h('button', { key: 'b', type: 'button', className: 'btn sm', disabled: busy, onClick: () => onEndorse(c.did) }, 'Endorse…')]
        : h('span', { className: 'status idle' }, 'Does not declare you as its principal'))))
}

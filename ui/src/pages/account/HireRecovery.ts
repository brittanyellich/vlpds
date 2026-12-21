// Lost-tab recovery list. Plain createElement keeps it renderable under the
// `node --test` suite. Its buttons only recheck status or resume a reference;
// none of them submit signup.
import { createElement as h } from 'react'
import type { RecheckedStatus, Rechecked, UnfinishedOperation } from '../../lib/hireRecovery'

/** Guidance for a rechecked status. Only `reserved` may lead to a signup, and only by the owner's own submit. */
export function advice(status: RecheckedStatus): { kind: 'ok' | 'warn'; text: string; resumable: boolean } {
  switch (status) {
    case 'ready':
      return { kind: 'ok', text: 'This agent account is ready. No further signup is needed.', resumable: true }
    case 'reserved':
      return { kind: 'ok', text: 'This operation is reserved and no signup has run. You can resume it and submit signup yourself.', resumable: true }
    case 'pending':
      return { kind: 'warn', text: 'Signup may have run. Pause and check status first; do not start another signup.', resumable: false }
    case 'needsReconciliation':
      return { kind: 'warn', text: 'The signup outcome is uncertain and needs reconciliation. Pause: do not retry or start another signup.', resumable: false }
  }
}

/** The handle the owner typed versus the selected operation's handle; never swapped silently. */
export function handleMismatch(typed: string | undefined, op: { handle: string }): string | null {
  const wanted = (typed ?? '').trim().toLowerCase()
  return wanted && wanted !== op.handle
    ? `You entered ${wanted}, but this operation is for ${op.handle}. The entered handle was not changed.`
    : null
}

const label: Record<string, string> = {
  reserved: 'reserved', pending: 'pending', needsReconciliation: 'needs reconciliation', ready: 'ready',
}

export function HireRecovery({ operations, selected, rechecked, checking, error, typedHandle, onSelect, onResume }: {
  operations: UnfinishedOperation[]
  selected?: string
  rechecked?: Rechecked
  checking?: boolean
  error?: string
  typedHandle?: string
  onSelect?: (operationId: string) => void
  onResume?: (op: Rechecked) => void
}) {
  if (!operations.length) return null
  const chosen = operations.find(op => op.operationId === selected)
  const result = rechecked && rechecked.operationId === selected ? rechecked : undefined
  const mismatch = chosen ? handleMismatch(typedHandle, chosen) : null
  const guide = result ? advice(result.status) : undefined
  return h(
    'section',
    { className: 'hire-recovery', 'aria-label': 'Unfinished agent signups' },
    h('h3', null, 'Unfinished agent signups'),
    h('p', null, 'These signups were started from this account. Check one before starting another.'),
    h('ul', null, ...operations.map(op => h('li', { key: op.operationId },
      h('span', null, h('strong', null, op.handle), ` (${label[op.status]})`), ' ',
      h('button', { type: 'button', className: 'btn', disabled: checking, onClick: () => onSelect?.(op.operationId) },
        'Check status'),
    ))),
    error && h('div', { className: 'notice err', role: 'alert' }, h('p', null, error)),
    mismatch && h('div', { className: 'notice warn', role: 'status' }, h('p', null, mismatch)),
    checking && h('p', { role: 'status' }, 'Checking agent provisioning…'),
    result && guide && h('div', { className: `notice ${guide.kind === 'warn' ? 'warn' : 'ok'}`, role: 'status' },
      h('p', null, h('strong', null, result.handle), ` is ${label[result.status]}. ${guide.text}`)),
    result && guide?.resumable && !mismatch && h('button', { type: 'button', className: 'btn', onClick: () => onResume?.(result) },
      `Resume ${result.handle}`),
  )
}

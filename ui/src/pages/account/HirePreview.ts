// Read-only hire preview. Plain createElement keeps it renderable under the
// `node --test` suite; it has no handlers, links, or network calls.
import { createElement as h, type ReactNode } from 'react'
import type { HirePreview as Preview } from '../../lib/hirePreview'

const row = (label: string, value: ReactNode) =>
  h('div', { className: 'hire-row' }, h('dt', null, label), h('dd', null, value))

const list = (items: string[], empty: string) =>
  items.length ? h('ul', null, ...items.map((item, index) => h('li', { key: index }, item))) : h('p', null, empty)

export function HirePreview({ preview }: { preview: Preview }) {
  const p = preview
  return h(
    'section',
    { className: 'panel hire-preview', style: { overflowWrap: 'anywhere' }, 'aria-label': 'Hire preview' },
    h('header', null, h('div', null, h('h2', null, 'Hire preview'), h('p', null, 'Review only. Nothing is created here.'))),
    h(
      'div',
      { className: 'body' },
      ...p.warnings.map((w, index) =>
        h('div', { key: `warning-${index}`, className: `notice ${w.level === 'block' ? 'err' : 'warn'}`, role: w.level === 'block' ? 'alert' : 'status' },
          h('div', null, h('p', null, w.text))),
      ),
      h(
        'dl',
        { className: 'hire-summary' },
        row('Identity', h('span', null, h('strong', null, p.identity.heading), ' ', p.identity.detail)),
        row('Role', p.role),
        row('Host', p.host),
        row('Budget', `${p.budget.incrementalCost} incremental, charged to ${p.budget.costCentre}`),
        row('Stop owner', p.stopOwner),
        row('Capacity', p.capacity),
      ),
      h('h3', null, 'Vault access'),
      h('div', { className: 'notice warn', role: 'note' }, h('div', null, h('p', null, p.vaultNotice))),
      // Keyed by position: vault IDs are display text and must never collapse two rows.
      ...p.vaults.map((v, index) =>
        h(
          'article',
          { key: `vault-${index}`, className: 'hire-vault' },
          h('h4', null, v.name),
          h('p', null, h('strong', null, v.exposure)),
          h('p', null, v.approval),
          h('h5', null, 'Can see it now'),
          list(v.now, 'Nobody'),
          h('h5', null, 'Could see it after this hire'),
          list(v.after, 'Nobody'),
        ),
      ),
      p.steps.length ? h('h3', null, 'Steps after approval') : null,
      p.steps.length ? h('ol', null, ...p.steps.map((s, index) => h('li', { key: index }, s))) : null,
      p.macSteps.length ? h('h3', null, 'Needs a Mac') : null,
      p.macSteps.length ? list(p.macSteps, '') : null,
      p.nextIrreversibleStep ? h('p', null, h('strong', null, 'Next irreversible step: '), p.nextIrreversibleStep) : null,
      h('p', { className: 'hire-decline' }, p.declineNote),
    ),
  )
}

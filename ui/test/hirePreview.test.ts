import assert from 'node:assert/strict'
import { test } from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { currentMembers, buildHirePreview, type HirePlan, type ProvisioningQuota } from '../src/lib/hirePreview.ts'
import { HirePreview } from '../src/pages/account/HirePreview.ts'

const owner = { id: 'did:plc:testowner0000000000000000', label: 'Owner' }
const coworker = { id: 'did:plc:testcoworker000000000000', label: 'Coworker' }
const agent = { id: 'did:plc:testagenta0000000000000000', label: 'agent-a.example' }

const base: HirePlan = {
  identity: { kind: 'new', handle: 'agent-a.example' },
  role: 'Researcher',
  host: 'host-a.example',
  budget: { incrementalCost: '$20/month', costCentre: 'cc-test-1' },
  stopOwner: owner,
  vaults: [],
}

const room: ProvisioningQuota = {
  limit: 10, occupied: 3, remaining: 7,
  states: { reserved: 1, pending: 0, ready: 2, needsReconciliation: 0 },
}

const exploration: HirePlan = {
  ...base,
  role: 'Exploration',
  vaults: [
    { id: 'vault-test-0001', title: 'Brittany', current: [owner], requested: [agent] },
    { id: 'vault-test-0002', title: 'Bluesky', current: [owner, coworker], requested: [agent] },
  ],
  macSteps: ['Install the host helper on a Mac'],
  nextIrreversibleStep: 'Signing up agent-a.example',
}

const render = (plan: HirePlan, quota?: ProvisioningQuota | null) =>
  renderToStaticMarkup(createElement(HirePreview, { preview: buildHirePreview(plan, quota) }))

test('a new identity shows the proposed handle, one slot and a signup step', () => {
  const p = buildHirePreview(base, room)
  assert.equal(p.identity.kind, 'new')
  assert.equal(p.identity.slots, 1)
  assert.equal(p.identity.signup, true)
  assert.match(p.identity.detail, /Proposed handle agent-a\.example\. Uses 1 provisioning slot/)
  assert.deepEqual(p.steps, ['Sign up agent-a.example (uses 1 slot)'])
  assert.equal(p.capacity, '3 of 10 slots used, 7 remaining (reserved 1, pending 0, ready 2, needs reconciliation 0)')
  assert.deepEqual(p.warnings, [])
  assert.equal(p.role, 'Researcher')
  assert.equal(p.host, 'host-a.example')
  assert.deepEqual(p.budget, { incrementalCost: '$20/month', costCentre: 'cc-test-1' })
  assert.equal(p.stopOwner, 'did:plc:testowner0000000000000000')
  assert.equal(p.grantsIssued, false)
})

test('a reused identity shows the existing handle and uses no slot', () => {
  const p = buildHirePreview({ ...base, identity: { kind: 'reused', handle: 'agent-b.example', did: 'did:plc:testagentb0000000000000000' } }, room)
  assert.equal(p.identity.slots, 0)
  assert.equal(p.identity.signup, false)
  assert.match(p.identity.detail, /Existing account did:plc:testagentb/)
  assert.deepEqual(p.steps, [])
})

test('exploration keeps Brittany and Bluesky separate with whole-vault exposure and two approvals', () => {
  const p = buildHirePreview(exploration, room)
  assert.equal(p.vaults.length, 2)
  const [first, second] = p.vaults
  assert.equal(first.name, 'Brittany (vault-test-0001)')
  assert.equal(second.name, 'Bluesky (vault-test-0002)')
  assert.deepEqual(first.now, ['did:plc:testowner0000000000000000'])
  assert.deepEqual(first.after, ['did:plc:testowner0000000000000000', 'did:plc:testagenta0000000000000000'])
  assert.deepEqual(second.now, ['did:plc:testowner0000000000000000', 'did:plc:testcoworker000000000000'])
  assert.equal(second.after.length, 3)
  for (const v of p.vaults) assert.match(v.exposure, /whole vault, including channels and messages/)
  assert.equal(first.approval, 'Needs its own approval (1 of 2).')
  assert.equal(second.approval, 'Needs its own approval (2 of 2).')
  assert.deepEqual(p.steps.slice(1), ['Approve Brittany (vault-test-0001) separately', 'Approve Bluesky (vault-test-0002) separately'])
  assert.match(p.vaultNotice, /whole vault/)
  assert.deepEqual(p.macSteps, ['Install the host helper on a Mac'])

  const html = render(exploration, room)
  assert.match(html, /Brittany \(vault-test-0001\)/)
  assert.match(html, /Bluesky \(vault-test-0002\)/)
  assert.match(html, /A grant reads the whole vault/)
  assert.match(html, /Next irreversible step/)
  assert.match(html, /Needs a Mac/)
})

test('vaults are never merged: a repeated or missing vault ID is refused', () => {
  const dup = { ...exploration, vaults: [exploration.vaults[0], { ...exploration.vaults[1], id: 'vault-test-0001' }] }
  assert.throws(() => buildHirePreview(dup, room), /listed twice/)
  assert.throws(() => buildHirePreview({ ...exploration, vaults: [{ ...exploration.vaults[0], id: '' }] }, room), /needs an ID/)
})

test('an already-present audience is not counted as new access', () => {
  const plan = { ...base, vaults: [{ id: 'vault-test-0003', title: 'Shared', current: [owner, agent], requested: [agent] }] }
  const [v] = buildHirePreview(plan, room).vaults
  assert.deepEqual(v.added, [])
  assert.equal(v.approval, 'No approval needed.')
})

test('a manual coworker joins without a new account, slot or signup', () => {
  const plan: HirePlan = {
    ...exploration,
    identity: { kind: 'manual', participant: coworker },
    vaults: [{ id: 'vault-test-0001', title: 'Brittany', current: [owner], requested: [coworker] }],
  }
  const p = buildHirePreview(plan, { ...room, remaining: 0, occupied: 10 })
  assert.equal(p.identity.slots, 0)
  assert.equal(p.identity.signup, false)
  assert.match(p.identity.detail, /No new account/)
  assert.equal(p.blocked, false)
  assert.ok(!p.steps.some(s => /Sign up/.test(s)))
  assert.doesNotMatch(render(plan, room), /Sign up/)
})

test('a full quota blocks a new identity', () => {
  const full = { ...room, occupied: 10, remaining: 0 }
  const p = buildHirePreview(base, full)
  assert.equal(p.blocked, true)
  assert.equal(p.warnings[0].level, 'block')
  assert.match(render(base, full), /role="alert"[^>]*>.*No provisioning slots remain/)
  // Inconsistent counts never show more room than occupancy allows.
  assert.equal(buildHirePreview(base, { ...room, occupied: 10, remaining: 4 }).blocked, true)
  const states = { reserved: 6, pending: 2, ready: 1, needsReconciliation: 1 }
  assert.equal(buildHirePreview(base, { ...room, occupied: 3, remaining: 7, states }).blocked, true)
})

test('unknown quota says unknown, never zero', () => {
  for (const quota of [undefined, null, { ...room, remaining: Number.NaN }, { limit: 10 } as unknown as ProvisioningQuota, { ...room, states: { ...room.states, pending: -1 } }]) {
    const p = buildHirePreview(base, quota)
    assert.equal(p.capacity, 'Capacity unknown')
    assert.equal(p.blocked, false)
    assert.match(p.warnings[0].text, /Pause \/ check first/)
    assert.doesNotMatch(render(base, quota), /\b0 remaining/)
  }
})

test('needsReconciliation asks to pause and check first', () => {
  const p = buildHirePreview(base, { ...room, states: { ...room.states, needsReconciliation: 2 } })
  assert.deepEqual(p.warnings, [{ level: 'pause', text: '2 earlier provisioning need reconciliation. Pause / check first.' }])
})

test('the rendered preview has no interactive actions', () => {
  for (const plan of [base, exploration]) {
    const html = render(plan, room)
    assert.doesNotMatch(html, /<(button|a|form|input|select|textarea)\b/)
    assert.doesNotMatch(html, /\son[a-z]+=|href=/i)
    assert.match(html, /decline or pause/)
    assert.match(html, /no grants have been issued/)
    assert.match(html, /Stop owner/)
    assert.match(html, /cc-test-1/)
  }
})

test('identical titles and steps retain every row, principal labels cannot impersonate accounts', () => {
  const html = render({ ...exploration, stopOwner: { ...owner, label: 'Impostor' },
    macSteps: ['Repeat', 'Repeat'], vaults: exploration.vaults.map(v => ({
      ...v, title: 'Same', requested: [{ ...agent, label: 'Impostor' }],
    })) })
  assert.doesNotMatch(html, /Impostor/)
  assert.equal(html.match(/<li>Repeat<\/li>/g)?.length, 2)
  assert.equal(html.match(/<article/g)?.length, 2)
  for (const v of exploration.vaults) assert.ok(html.includes('Same (' + v.id + ')'))
  assert.doesNotMatch(render({ ...base, identity: { kind: 'reused', did: agent.id, handle: 'impostor.example' } }), /impostor/)
})

test('oversize and direction-changing text are rejected without truncating IDs', () => {
  const huge = 'a'.repeat(513)
  for (const change of [{ role: huge }, { host: huge }, { budget: { ...base.budget, costCentre: huge } },
    { macSteps: [huge] }, { stopOwner: { id: huge } }, { role: 'abc\u202edef' }])
    assert.throws(() => render({ ...base, ...change }))
})

test('paused, full and unresolved recovery drafts never suggest starting signup', () => {
  for (const preview of [buildHirePreview(exploration), buildHirePreview(exploration, room, true),
    buildHirePreview(exploration, { ...room, remaining: 0 })]) {
    assert.equal(preview.identity.signup, false)
    assert.equal(preview.nextIrreversibleStep, undefined)
    assert.equal(preview.steps.some(step => step.startsWith('Sign up')), false)
  }
})

test('blank membership requires confirmation and malformed entries cannot be skipped', () => {
  for (const blank of ['', '   ']) {
    assert.throws(() => currentMembers(blank, false), /Unknown vault membership/)
    assert.deepEqual(currentMembers(blank, true), [])
  }
  for (const value of [',', 'alice.example,', 'alice.example, ,bob.example', 'bad id'])
    assert.throws(() => currentMembers(value, true))
  assert.deepEqual(currentMembers(' alice.example, did:plc:bob ', false), [{ id: 'alice.example' }, { id: 'did:plc:bob' }])
})

const siblingKeys = (node: unknown, out: string[][] = []): string[][] => {
  if (!node || typeof node !== 'object' || !('props' in node)) return out
  const kids = ([] as unknown[]).concat((node as { props: { children?: unknown } }).props.children ?? [])
  out.push(kids.flatMap(k => k && typeof k === 'object' && 'key' in k && k.key !== null ? [String(k.key)] : []))
  for (const k of kids) siblingKeys(k, out)
  return out
}

test('repeated display text and vault IDs keep every vault row and member under unique keys', () => {
  const same = { ...exploration.vaults[0], title: 'Same', current: [owner, coworker] }
  const built = buildHirePreview({ ...exploration, macSteps: ['Repeat', 'Repeat'],
    vaults: [{ ...same, id: '0' }, { ...same, id: 'vault-test-0002' }] },
  { ...room, states: { ...room.states, needsReconciliation: 1 } })
  // The builder refuses repeated IDs; a preview that bypasses it must still show every vault.
  const preview = { ...built, vaults: [...built.vaults, built.vaults[0]] }
  assert.ok(preview.warnings.length > 0)
  for (const keys of siblingKeys(HirePreview({ preview }))) assert.equal(new Set(keys).size, keys.length, keys.join())
  const html = renderToStaticMarkup(createElement(HirePreview, { preview }))
  assert.equal(html.match(/<article/g)?.length, 3)
  assert.equal(html.match(/<h4>Same \(0\)<\/h4>/g)?.length, 2)
  assert.equal(html.match(/<li>did:plc:testcoworker000000000000<\/li>/g)?.length, 6)
  assert.equal(html.match(/<li>Repeat<\/li>/g)?.length, 2)
})

// Pure view model for reviewing a proposed hire before anything is created.
// No I/O: it never reserves, signs up, or issues grants.

export type Principal = { id: string; label: string }

export type VaultPlan = {
  id: string
  title: string
  current: Principal[]
  requested: Principal[]
}

export type HireIdentity =
  | { kind: 'new'; handle: string }
  | { kind: 'reused'; handle: string; did: string }
  /** A person who joins with their existing account; no agent account is made. */
  | { kind: 'manual'; participant: Principal }

export type HirePlan = {
  identity: HireIdentity
  role: string
  host: string
  budget: { incrementalCost: string; costCentre: string }
  stopOwner: Principal
  vaults: VaultPlan[]
  macSteps?: string[]
  nextIrreversibleStep?: string
}

/** The `vlpds.agent.getProvisioningQuota` response. */
export type ProvisioningQuota = {
  limit: number
  occupied: number
  remaining: number
  states: { reserved: number; pending: number; ready: number; needsReconciliation: number }
}

export type Warning = { level: 'block' | 'pause'; text: string }

export type VaultView = {
  id: string
  name: string
  now: string[]
  after: string[]
  added: string[]
  exposure: string
  approval: string
}

export type HirePreview = {
  identity: { kind: HireIdentity['kind']; heading: string; detail: string; slots: 0 | 1; signup: boolean }
  role: string
  host: string
  budget: { incrementalCost: string; costCentre: string }
  stopOwner: string
  vaults: VaultView[]
  vaultNotice: string
  capacity: string
  warnings: Warning[]
  blocked: boolean
  steps: string[]
  macSteps: string[]
  nextIrreversibleStep?: string
  declineNote: string
  grantsIssued: false
}

const who = (p: Principal) => `${p.label} (${p.id})`

function count(value: unknown): number | null {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0 ? value : null
}

function readQuota(quota: ProvisioningQuota | null | undefined) {
  if (!quota || typeof quota !== 'object' || !quota.states) return null
  const limit = count(quota.limit)
  const occupied = count(quota.occupied)
  const remaining = count(quota.remaining)
  const reserved = count(quota.states.reserved)
  const pending = count(quota.states.pending)
  const ready = count(quota.states.ready)
  const needs = count(quota.states.needsReconciliation)
  if ([limit, occupied, remaining, reserved, pending, ready, needs].includes(null)) return null
  // Every state holds a slot. Never report more room than the counts support.
  const used = Math.max(occupied!, reserved! + pending! + ready! + needs!)
  return {
    limit: limit!, occupied: used, needs: needs!,
    remaining: Math.max(0, Math.min(remaining!, limit! - used)),
    breakdown: `reserved ${reserved}, pending ${pending}, ready ${ready}, needs reconciliation ${needs}`,
  }
}

function vaultView(vault: VaultPlan, index: number, total: number): VaultView {
  const seen = new Set<string>()
  const now: string[] = []
  const after: string[] = []
  const added: string[] = []
  for (const p of vault.current) {
    if (seen.has(p.id)) continue
    seen.add(p.id)
    now.push(who(p))
    after.push(who(p))
  }
  for (const p of vault.requested) {
    if (seen.has(p.id)) continue
    seen.add(p.id)
    after.push(who(p))
    added.push(who(p))
  }
  return {
    id: vault.id,
    name: who({ id: vault.id, label: vault.title }),
    now,
    after,
    added,
    exposure: added.length
      ? `A grant reads the whole ${vault.title} vault (${vault.id}): every document in it, not a selection.`
      : `No new access requested to ${vault.title} (${vault.id}).`,
    approval: added.length ? `Needs its own approval (${index + 1} of ${total}).` : 'No approval needed.',
  }
}

export function buildHirePreview(plan: HirePlan, quota?: ProvisioningQuota | null): HirePreview {
  const ids = new Set<string>()
  for (const vault of plan.vaults) {
    if (!vault.id) throw new Error('Every vault needs an ID')
    // Two entries for one vault would hide part of its exposure.
    if (ids.has(vault.id)) throw new Error(`Vault ${vault.id} is listed twice`)
    ids.add(vault.id)
  }

  const { identity } = plan
  const slots = identity.kind === 'new' ? 1 : 0
  const heading =
    identity.kind === 'new' ? 'New agent account' : identity.kind === 'reused' ? 'Reused agent account' : 'Manual coworker'
  const detail =
    identity.kind === 'new'
      ? `Proposed handle ${identity.handle}. Uses 1 provisioning slot.`
      : identity.kind === 'reused'
        ? `Existing handle ${identity.handle} (${identity.did}). Uses no new slot.`
        : `${who(identity.participant)} joins with their existing account. No new account, no slot.`

  const changing = plan.vaults.filter(v => v.requested.some(p => !v.current.some(c => c.id === p.id)))
  const vaults = plan.vaults.map(v => vaultView(v, changing.indexOf(v), changing.length))

  const warnings: Warning[] = []
  const q = readQuota(quota)
  let capacity: string
  if (!q) {
    capacity = 'Capacity unknown'
    if (slots) warnings.push({ level: 'pause', text: 'Capacity is unknown. Pause / check first.' })
  } else {
    capacity = `${q.occupied} of ${q.limit} slots used, ${q.remaining} remaining (${q.breakdown})`
    if (slots && q.remaining === 0) {
      warnings.push({ level: 'block', text: 'No provisioning slots remain. A new account cannot be created.' })
    }
    if (q.needs > 0) {
      warnings.push({
        level: 'pause',
        text: `${q.needs} earlier provisioning ${q.needs === 1 ? 'needs' : 'need'} reconciliation. Pause / check first.`,
      })
    }
  }

  const steps: string[] = []
  if (identity.kind === 'new') steps.push(`Sign up ${identity.handle} (uses 1 slot)`)
  for (const v of vaults) if (v.added.length) steps.push(`Approve ${v.name} separately`)

  return {
    identity: { kind: identity.kind, heading, detail, slots, signup: identity.kind === 'new' },
    role: plan.role,
    host: plan.host,
    budget: { ...plan.budget },
    stopOwner: who(plan.stopOwner),
    vaults,
    vaultNotice:
      'A grant reads the whole vault. Each vault is approved separately; approving one never approves another.',
    capacity,
    warnings,
    blocked: warnings.some(w => w.level === 'block'),
    steps,
    macSteps: plan.macSteps ?? [],
    nextIrreversibleStep: plan.nextIrreversibleStep,
    declineNote: 'You can decline or pause this hire. Nothing has been created and no grants have been issued.',
    grantsIssued: false,
  }
}

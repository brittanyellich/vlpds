// Lost-tab hire recovery. It only reads: it lists the owner's unfinished
// operations and rechecks one with getProvisioningStatus. It never sends
// vlpds.agent.provision and never retries on its own.

export type UnfinishedStatus = 'reserved' | 'pending' | 'needsReconciliation'
export type UnfinishedOperation = { operationId: string; handle: string; status: UnfinishedStatus }
export type RecheckedStatus = UnfinishedStatus | 'ready'
export type Rechecked = { operationId: string; handle: string; status: RecheckedStatus; did?: string }

/** Owner-bound GET. The caller derives the owner from the session. */
export type ReadCall = <T>(method: 'vlpds.agent.listUnfinishedProvisioning' | 'vlpds.agent.getProvisioningStatus',
  params?: Record<string, string>) => Promise<T>

const ID = /^[A-Za-z0-9]{1,64}$/
const UNFINISHED: readonly string[] = ['reserved', 'pending', 'needsReconciliation']

export function parseUnfinished(body: unknown): UnfinishedOperation[] {
  const list = (body as { operations?: unknown } | null)?.operations
  if (!Array.isArray(list)) return []
  return list.flatMap(item => {
    const { operationId, handle, status } = (item ?? {}) as Record<string, unknown>
    return typeof operationId === 'string' && ID.test(operationId) && typeof handle === 'string' &&
      typeof status === 'string' && UNFINISHED.includes(status)
      ? [{ operationId, handle, status: status as UnfinishedStatus }]
      : []
  })
}

export async function listUnfinished(call: ReadCall): Promise<UnfinishedOperation[]> {
  return parseUnfinished(await call('vlpds.agent.listUnfinishedProvisioning'))
}

/** Recheck one listed operation. Anything not in `listed` is refused unsent. */
export async function recheck(call: ReadCall, listed: UnfinishedOperation[], operationId: string): Promise<Rechecked> {
  const known = listed.find(op => op.operationId === operationId)
  if (!known) throw new Error('That operation is not one of your unfinished signups')
  const current = await call<Rechecked>('vlpds.agent.getProvisioningStatus', { operationId })
  if (current?.operationId !== known.operationId || current.handle !== known.handle) {
    throw new Error('The status response did not match the selected operation')
  }
  return current
}

/** Persist only the operation reference (no email, password or invite). */
export function rememberOperation(storage: Pick<Storage, 'setItem'>, key: string, op: { operationId: string; handle: string }) {
  storage.setItem(key, JSON.stringify({ operationId: op.operationId, handle: op.handle }))
}

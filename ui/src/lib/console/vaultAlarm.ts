// An attended window starts only on a fresh, complete singleton report.
// No fallback to local charts, cached peer samples or a replacement process.
type Snapshot = {
  status: string
  at?: number
  time?: number
  error?: unknown
  unreachable: string[]
  nodes: {node: string; reachable: boolean; self: boolean
    raw: {vaultBoot?: string; vaultAlertsDroppedTotal?: number}}[]
}
export type WindowState = { stop: string } | { boot: string; node: string; time: number; at: number }
export const gap = 10_000
export function observeVault(s: Snapshot, now: number, prev?: WindowState): WindowState {
  if (prev && 'stop' in prev) return prev
  const { at, time } = s
  const drops = s.nodes.reduce((sum, n) => {
    const value = n.raw.vaultAlertsDroppedTotal
    return n.reachable && typeof value === 'number' && value > 0 ? sum + value : sum
  }, 0)
  if (drops > 0) return {stop: 'Vault alert drops: ' + drops + '.'}
  if (s.status !== 'ok' || s.error || s.unreachable.length || s.nodes.length !== 1 ||
      !s.nodes[0].reachable || !s.nodes[0].self || !s.nodes[0].node)
    return {stop: 'Exactly one reachable serving node is required.'}
  const { node, raw } = s.nodes[0]
  const boot = raw.vaultBoot
  if (!boot || !/^[A-Za-z0-9_-]{22}$/.test(boot) || raw.vaultAlertsDroppedTotal !== 0)
    return {stop: 'Vault counter or process identity unavailable.'}
  if (!at || !time || !Number.isSafeInteger(at) || !Number.isSafeInteger(time) || now < at || now - at >= gap)
    return {stop: 'Live metrics are stale.'}
  if (prev) {
    if (boot !== prev.boot || node !== prev.node) return {stop: 'Serving process changed.'}
    if (at < prev.at || time < prev.time || at - prev.at >= gap || time - prev.time >= gap)
      return {stop: 'Monitoring gap or clock change.'}
    // A cached response with a fresh query timestamp must not extend the window.
    if (time === prev.time) return now - prev.at >= gap ? {stop: 'Server sample stalled.'} : prev
  }
  return {boot, node, at, time}
}

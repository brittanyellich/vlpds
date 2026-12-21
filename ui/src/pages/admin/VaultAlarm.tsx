import { useEffect, useState } from 'react'
import type { NodeMetricsState } from '../../lib/console/nodeMetrics'
import { observeVault, type WindowState } from '../../lib/console/vaultAlarm'

const marker = 'vault-drill-attended'
function previous(): WindowState | undefined {
  try {
    if (sessionStorage.getItem(marker)) return {stop: 'Monitoring was interrupted.'}
  } catch { return {stop: 'Tab storage unavailable.'} }
}

export function VaultAlarm({metrics}: {metrics: NodeMetricsState}) {
  const [windowState, setWindow] = useState(previous)
  const armed = !!windowState && !('stop' in windowState)
  useEffect(() => {
    if (!armed) return
    const check = () => setWindow(prev => observeVault(metrics, Date.now(), prev))
    const interrupt = () => setWindow({stop: 'Monitoring was interrupted.'})
    check()
    const tick = setInterval(check, 1000)
    window.addEventListener('pagehide', interrupt)
    document.addEventListener('visibilitychange', interrupt)
    return () => {
      clearInterval(tick)
      window.removeEventListener('pagehide', interrupt)
      document.removeEventListener('visibilitychange', interrupt)
    }
  }, [metrics, armed])
  if (!windowState && !metrics.nodes.some(n => n.raw.vaultBoot || n.raw.vaultAlertsDroppedTotal !== undefined)) return null
  const state = windowState ?? observeVault(metrics, Date.now())
  const stopped = 'stop' in state
  function arm() {
    try {
      sessionStorage.setItem(marker, '1')
      setWindow(observeVault(metrics, Date.now()))
    } catch { setWindow({stop: 'Tab storage unavailable.'}) }
  }
  function end() {
    if (!window.confirm('End monitoring only after closing the drill and checking revocation. Continue?')) return
    try { sessionStorage.removeItem(marker); setWindow(undefined) }
    catch { setWindow({stop: 'Tab storage unavailable.'}) }
  }
  return <aside role={stopped ? 'alert' : 'status'} className={stopped ? 'cx-errbox' : 'cx-banner'}
    style={{position:'sticky', top:0, zIndex:5, background:stopped ? '#7c1e26' : '#15374b', color:'white', padding:12}}>
    {stopped ? <strong>STOP vault drill. {state.stop} Close access and investigate.</strong>
      : <strong>Vault alert drops: 0 · 1 node · {windowState ? 'Monitoring. Keep this window visible.' : 'Not monitoring.'}</strong>}
    {' '}{windowState ? <button type="button" className="cx-btn" onClick={end}>End monitoring</button>
      : !stopped && <button type="button" className="cx-btn" onClick={arm}>Start attended drill</button>}
  </aside>
}

// Offline only. Consume complete, isolated trial message streams. Reject unknown
// records rather than guessing which encodings or fragments might be sensitive.
import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'

const cases = [
  'review', 'enrollment', 'offline-stop', 'account-stop', 'translator', 'supervisor',
]
const alerts = new Set([
  'ALERT host translator stopped; check identity, credentials, rotation and listener',
  'ALERT host translator credential rotation due within seven days',
  'ALERT host translator accept failed; backing off',
  'ALERT host translator listener restarting in one minute',
  ...['INVENTORY', 'IDENTITY', 'GROUPS', 'CREDENTIALS', 'ROTATION', 'BIND', 'ACCEPT_LIMIT']
    .map(reason => 'ALERT host translator stopped reason=' + reason),
])

export function clean(run, bytes) {
  if (!/^[a-f0-9]{32}$/.test(run) || typeof run !== 'string') return false
  const lines = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes).split('\n')
  if (lines.at(-1) !== '') return false
  let i = 0
  for (const name of cases) {
    const prefix = 'TRACE-CHECK ' + run + ' ' + name
    if (lines[i++] !== prefix + ' BEGIN') return false
    // All application output is forbidden except the exact supervisor messages.
    if (name === 'supervisor') {
      let exit = false
      while (alerts.has(lines[i])) {
        if (lines[i].startsWith('ALERT host translator stopped')) exit = true
        i++
      }
      if (!exit) return false
    }
    if (lines[i++] !== prefix + ' END') return false
  }
  return i === lines.length - 1
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  let ok = false
  try {
    ok = process.argv.length === 3 && clean(process.argv[2], readFileSync(0))
  } catch {
    // Never echo input, file names, malformed bytes or parser diagnostics.
  }
  console.log(ok ? 'PASS' : 'FAIL')
  process.exitCode = ok ? 0 : 1
}

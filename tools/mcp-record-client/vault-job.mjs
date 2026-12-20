// Render only. UID and GID values come from the reviewed installer inventory.
import { pathToFileURL } from 'node:url'

export function render(agent, service, caller, group, primary) {
  const ids = [service, caller, group, primary]
  if (typeof agent !== 'string' || !/^[a-z][a-z0-9]{0,17}$/.test(agent) ||
      ids.some(n => !Number.isSafeInteger(n) || n <= 0 || n >= 2147483647) ||
      service === caller || group === primary) throw Error('Invalid reader inventory')
  const base = '/Library/AgentReaders/' + agent
  const args = [base + '/vault-launch', ...ids, agent]
  const socket = (path, mode) => `<dict>
    <key>SockFamily</key><string>Unix</string>
    <key>SockType</key><string>stream</string>
    <key>SockPathName</key><string>${base}/${path}</string>
    <key>SockPathMode</key><integer>${mode}</integer>
  </dict>`
  return `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>Label</key><string>local.fnread.${agent}</string>
  <key>UserName</key><string>${agent}fnread</string>
  <key>Disabled</key><true/>
  <key>RunAtLoad</key><false/>
  <key>KeepAlive</key><false/>
  <key>ThrottleInterval</key><integer>30</integer>
  <key>ProgramArguments</key><array>${args.map(v => '<string>' + v + '</string>').join('')}</array>
  <key>Sockets</key><dict>
    <key>Tool</key>${socket('sock/tool', 0o660)}
    <key>Desk</key>${socket('state/desk', 0o600)}
  </dict>
</dict></plist>`
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [agent, ...ids] = process.argv.slice(2)
  if (ids.length !== 4 || ids.some(v => !/^[1-9][0-9]*$/.test(v))) throw Error('Invalid inventory')
  console.log(render(agent, ...ids.map(Number)))
}

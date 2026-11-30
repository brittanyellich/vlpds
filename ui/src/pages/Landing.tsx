import { Fragment } from 'react'
import { Topbar, CopyText, Status } from '../components/ui'
import { brand } from '../lib/brand'
import { useLoad, useSession } from '../lib/hooks'
import { Link } from '../lib/router'
import { call } from '../lib/xrpc'

type Describe = {
  did: string
  availableUserDomains: string[]
  inviteCodeRequired?: boolean
  links?: { privacyPolicy?: string; termsOfService?: string }
  contact?: { email?: string }
}

export function Landing() {
  const session = useSession()
  const d = useLoad<Describe>(() => call('com.atproto.server.describeServer'), [])
  const health = useLoad<{ version?: string }>(() => call('_health'), [])
  const host = location.host
  const isCrate = location.hostname === 'pds.crate.social'
  const title = isCrate ? 'Crate PDS' : brand.custom ? brand.name : host
  const info = d.data
  return (
    <div className={isCrate ? "landing-page crate-landing" : "landing-page"}>
      <Topbar name={isCrate ? "Crate" : undefined} where={isCrate ? "PDS" : undefined} />
      <main className="landing">
        <div>
          {title !== host && <span className="host-label mono">{host}</span>}
          <h1>{title}</h1>
          <p className="lede">A personal data server for the AT Protocol, for you and your agents.</p>
          <div className="actions">
            {session ? (
              <Link to="/account" className="btn primary">
                Open your account
              </Link>
            ) : (
              <>
                <Link to="/account" className="btn primary">
                  Sign in to manage your account
                </Link>
                <Link to="/account/signup" className="btn">
                  Create an account
                </Link>
              </>
            )}
          </div>
          {/* a full page load: /migrate is served with a CSP that lets it reach your current server */}
          <a href="/migrate" className="move-here">
            Already on Bluesky? Move here <span aria-hidden="true">&rarr;</span>
          </a>
          <div className="facts">
            <dl className="dl">
              <dt>Handles</dt>
              <dd>
                {info ? (
                  info.availableUserDomains.map((x, i) => (
                    <Fragment key={x}>
                      {i > 0 && ', '}
                      <span className="mono">you{x}</span>
                    </Fragment>
                  ))
                ) : d.error ? (
                  <span className="muted">Server info unavailable</span>
                ) : (
                  <span className="muted">…</span>
                )}
              </dd>
              <dt>New accounts</dt>
              <dd>
                {info ? (
                  info.inviteCodeRequired ? (
                    <Status kind="warn">Invite code required</Status>
                  ) : (
                    <Status kind="ok">Open sign-up</Status>
                  )
                ) : (
                  '…'
                )}
              </dd>
              <dt>Service DID</dt>
              <dd>{info ? <CopyText text={info.did} label="Copy service DID" /> : '…'}</dd>
              {info?.contact?.email && (
                <>
                  <dt>Contact</dt>
                  <dd>
                    <Email address={info.contact.email} />
                  </dd>
                </>
              )}
            </dl>
          </div>
        </div>
        <aside className="how" aria-labelledby="how-h">
          <div className="segments" aria-hidden="true">
            <div />
            <div />
            <div />
            <div />
          </div>
          <h2 id="how-h">How your data is kept</h2>
          <ol>
            <li>
              <strong>Every change is signed</strong>
              Each write becomes a commit signed with your account's key, so anyone can verify it came from you.
            </li>
            <li>
              <strong>Written to durable storage before it is confirmed</strong>
              Commits land in an append-only log in object storage; the app only hears "saved" once the log is durable.
            </li>
            <li>
              <strong>Published to the network</strong>
              The same log feeds this server's firehose, which relays and apps follow to see your updates.
            </li>
            <li>
              <strong>Yours to take elsewhere</strong>
              Export your whole repository as a CAR file at any time from your account.
            </li>
          </ol>
        </aside>
      </main>
      <footer className="footer">
        <span title={health.data?.version ? `vlpds ${health.data.version}` : undefined}>
          vlpds{health.data?.version ? <span className="mono muted"> {health.data.version.replace(/\+(.{0,12}).*/, '+$1')}</span> : null}
        </span>
        <Link to="/docs">Docs</Link>
        {isCrate ? <a href="https://admin.crate.social/">Operator console</a> : <Link to="/admin">Operator console</Link>}
        <a href="/xrpc/_health">Health</a>
        <a href="/.well-known/oauth-authorization-server">OAuth metadata</a>
        {info?.links?.privacyPolicy && <a href={info.links.privacyPolicy}>Privacy</a>}
        {info?.links?.termsOfService && <a href={info.links.termsOfService}>Terms</a>}
        {brand.links
          .filter((l) => l.label === 'Home' || l.label === 'Support')
          .map((l) => (
            <a key={l.label} href={l.url}>
              {l.label}
            </a>
          ))}
        {info?.contact?.email && (
          <span>
            Report abuse: <Email address={info.contact.email} />
          </span>
        )}
      </footer>
    </div>
  )
}

// Spelled out and without a mailto: href in the DOM so address harvesters scraping the page don't pick it up; the
// link is only built on click.
function Email({ address }: { address: string }) {
  const at = address.lastIndexOf('@')
  if (at < 0) return <span>{address}</span>
  const [local, domain] = [address.slice(0, at), address.slice(at + 1)]
  const parts = domain.split('.')
  return (
    <a
      href="#"
      className="email"
      onClick={(e) => {
        e.preventDefault()
        location.href = `mailto:${local}@${domain}`
      }}
    >
      {local}
      <span className="sep"> [at] </span>
      {parts.map((p, i) => (
        <span key={i}>
          {i > 0 && <span className="sep"> [dot] </span>}
          {p}
        </span>
      ))}
    </a>
  )
}

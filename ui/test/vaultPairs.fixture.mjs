export const owner = { did: 'did:plc:' + 'a'.repeat(24), handle: 'owner.example', accessJwt: 'fixture' }
export const csrf = 'b'.repeat(43)
export const access = 'Whole vault including channels and messages.'
export function pair(reader, skey, port, fingerprint, pages = 'whole') {
  const scope = `atproto space:ink.fieldnotes.vault?authority=${owner.did}&skey=${skey}&action=read`
  const client = 'http://localhost?' + new URLSearchParams({ scope, redirect_uri: `http://127.0.0.1:${port}/callback` })
  const terms = { agent: 'did:plc:' + reader.repeat(24), owner: owner.did, skey, client, pages,
    action: 'read', jkt: fingerprint.repeat(42) + 'A', expires: Math.floor(Date.now() / 1000) + 3600 }
  return { terms, version: 'opaque/' + fingerprint + '+1=', lastUsed: null }
}
export const first = pair('b', 'alpha', 10485, 'a')
export const second = { ...pair('c', 'alpha', 10486, 'b', ['page1', 'page2']), lastUsed: 1760000000 }
export const third = pair('b', 'beta', 10485, 'c')
export function proposal({ agent, skey, client, jkt, expires, pages }) {
  return { agent, skey, client, jkt, expires, pages }
}

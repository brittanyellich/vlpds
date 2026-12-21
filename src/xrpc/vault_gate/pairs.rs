//! The owner index is for discovery only. Authority always comes from the
//! agent partition's CAS-protected slot and the live Space membership.
use super::*;
use crate::state;
use serde_json::{json, Value};

const DIRECTORY: &str = "vault-read-v2-directory";
const INDEX: &str = "vault-read/v2/index/";
pub(super) fn valid_key(k: &str) -> bool {
    (1..=128).contains(&k.len()) && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
pub(super) fn plc(d: &str) -> bool {
    d.strip_prefix("did:plc:")
        .is_some_and(|x| x.len() == 24 && x.bytes().all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b)))
}
fn hash(v: &impl Serialize) -> String {
    b64u(sha256(serde_json::to_vec(v).unwrap()))
}

#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(untagged)]
pub(in crate::xrpc) enum Pages {
    All(String),
    Pins(Vec<String>),
}
impl Pages {
    pub(super) fn valid(&self) -> bool {
        match self {
            Self::All(v) => v == "whole",
            Self::Pins(v) => {
                (1..=6).contains(&v.len()) && v.iter().enumerate().all(|(i, k)| valid_key(k) && !v[..i].contains(k))
            }
        }
    }
    pub(in crate::xrpc) fn permits(&self, key: &str) -> bool {
        valid_key(key)
            && self.valid()
            && match self {
                Self::All(_) => true,
                Self::Pins(v) => v.iter().any(|k| k == key),
            }
    }
}
#[derive(Serialize, Deserialize)]
struct Pointer {
    agent: String,
    owner: String,
    skey: String,
}
impl Gate {
    // The directory outlives withdrawal and expiry. Each shard cleans its own audit rows.
    pub(super) async fn purge_pairs(&self, app: &App) {
        let Ok(rows) = super::super::internal::scan_private_anywhere(app, DIRECTORY, INDEX).await else {
            dropped();
            return;
        };
        for (key, row) in rows {
            let Ok(p) = serde_json::from_slice::<Pointer>(&row) else {
                dropped();
                continue;
            };
            if app.partition(&p.agent).is_err() {
                continue;
            }
            let Some(g) = self.pair(&p.agent, &p.owner, &p.skey, "") else {
                dropped();
                continue;
            };
            if key != format!("{INDEX}{}/{}", hash(&p.owner), hash(&p)) || g.purge(app).await.is_none() {
                alert(&self.private_alert, &p.owner, Alert::AuditFailure)
            }
        }
    }
    fn pointer(&self) -> Pointer {
        Pointer { agent: self.agent.clone(), owner: self.owner.clone(), skey: self.skey.clone() }
    }
    pub(super) fn slot(&self) -> String {
        format!("vault-read/v2/pair/{}", hash(&self.pointer()))
    }
    pub(super) fn audit(&self) -> String {
        format!("vault-read/v2/audit/{}", hash(&self.pointer()))
    }
    pub(super) fn pair(&self, agent: &str, owner: &str, skey: &str, client: &str) -> Option<Self> {
        (plc(agent) && plc(owner) && owner != agent && valid_key(skey)).then(|| Self {
            agent: agent.into(),
            owner: owner.into(),
            skey: skey.into(),
            client: client.into(),
            allowed: self.allowed.clone(),
            audit_key: self.audit_key,
            private_alert: self.private_alert.clone(),
        })
    }
    pub(super) fn for_scope(&self, agent: &str, scope: &str, client: &str) -> Option<Self> {
        let (owner, sk) = scope.strip_prefix("atproto space:ink.fieldnotes.vault?authority=")?.split_once("&skey=")?;
        let g = self.pair(agent, owner, sk.strip_suffix("&action=read")?, client)?;
        (g.scope() == scope).then_some(g)
    }
    pub(super) async fn membership(&self, app: &App) -> Option<String> {
        if !self.allowed.contains(&self.agent) {
            return None;
        }
        let sid = state::space_id(&self.uri());
        let db = &app.partition(&self.owner).ok()?.db;
        let marker = state::vault_membership_key(&self.owner, &sid, &self.agent);
        let epoch = db.get(&marker).await.ok()?;
        let raw = db.get(state::space_member_key(&self.owner, &sid, &self.agent)).await.ok()??;
        if !crate::space::rows::MemberRow::decode(&raw).ok()?.read {
            return None;
        }
        super::super::space::content::vault::live_member(app, &self.uri(), &self.agent, &self.allowed).await?;
        (db.get(&marker).await.ok()? == epoch).then(|| hash(&(self.uri(), epoch.as_deref())))
    }
    pub(super) async fn register(&self, app: &App, a: &Approval) -> Option<()> {
        // Reserve this proof key only once. A failed or racing enrollment
        // may burn a key, but cannot issue an approval or restore a slot.
        let owner_key = format!("vault-read/v2/proof/{}", a.terms.jkt);
        let index = format!("{INDEX}{}/{}", hash(&self.owner), hash(&self.pointer()));
        let value = Bytes::from(serde_json::to_vec(&self.pointer()).ok()?);
        app.private_cas(
            DIRECTORY,
            vec![Cond::eq(&owner_key, None)],
            vec![Op::put(owner_key, Some(value.clone())), Op::put(index, Some(value))],
        )
        .await
        .ok()?
        .applied
        .then_some(())
    }
    // None is a lookup or binding failure. Some(None) is an unrelated key:
    // PAR has no authenticated subject yet, so bind must enforce the roster.
    pub(super) async fn for_par(&self, app: &App, scope: &str, client: &str, jkt: &str) -> Option<Option<Self>> {
        if !valid_key(jkt) {
            return None;
        }
        let Some(raw) = app.get_private(DIRECTORY, &format!("vault-read/v2/proof/{jkt}")).await.ok()? else {
            return Some(None);
        };
        let p: Pointer = serde_json::from_slice(&raw).ok()?;
        let g = self.for_scope(&p.agent, scope, client)?;
        (g.owner == p.owner && g.skey == p.skey).then_some(Some(g))
    }
    pub(super) async fn by_sid(&self, app: &App, did: &str, sid: &str) -> Option<Self> {
        let p: Pointer =
            serde_json::from_slice(&app.get_private(did, &format!("vault-read/v2/session/{sid}")).await.ok()??).ok()?;
        self.pair(did, &p.owner, &p.skey, "")
    }
    pub(super) fn sid_op(&self, sid: &str) -> Op {
        Op::put(format!("vault-read/v2/session/{sid}"), Some(serde_json::to_vec(&self.pointer()).unwrap().into()))
    }
}
fn version(old: &Option<Bytes>) -> String {
    hash(&old.as_deref())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Form {
    action: String,
    agent: Option<String>,
    skey: Option<String>,
    client: Option<String>,
    jkt: Option<String>,
    expires: Option<i64>,
    pages: Option<Pages>,
    version: Option<String>,
    csrf: Option<String>,
    password: Option<String>,
    factor: Option<String>,
}
async fn listed(app: &App, root: &Gate, owner: &str, key: &str, row: &[u8]) -> Option<Option<(Value, bool)>> {
    let p: Pointer = serde_json::from_slice(row).ok()?;
    if p.owner != owner || key != format!("{INDEX}{}/{}", hash(&owner), hash(&p)) {
        return None;
    }
    let g = root.pair(&p.agent, owner, &p.skey, "")?;
    let old = app.get_private(&g.agent, &g.slot()).await.ok()?;
    let Some(bytes) = old.as_ref() else { return Some(None) };
    if bytes.starts_with(b"revoked-") {
        return Some(None);
    }
    let a: Approval = serde_json::from_slice(bytes).ok()?;
    if a.terms.owner != owner
        || a.terms.agent != g.agent
        || a.terms.skey != g.skey
        || !a.terms.pages.valid()
        || a.terms.action != "read"
        || !b64u_decode(&a.terms.jkt).is_some_and(|x| x.len() == 32 && b64u(x) == a.terms.jkt)
        || !(1..=4096).contains(&a.terms.client.len())
        || !a.terms.client.bytes().all(|c| c.is_ascii_graphic())
        || !(1..=8640000000000).contains(&a.terms.expires)
    {
        return None;
    }
    let last = match app.get_private(&g.agent, &g.audit()).await {
        Ok(None) => Some(None),
        Ok(Some(b)) => serde_json::from_slice::<Vec<Entry>>(&b)
            .ok()
            .map(|r| r.into_iter().filter(|r| r.allowed).map(|r| r.at).max()),
        Err(_) => None,
    };
    Some(Some((json!({"terms":a.terms,"version":version(&old),"lastUsed":last.flatten()}), last.is_none())))
}
async fn roster(app: &App, root: &Gate, owner: &str) -> Option<(Vec<Value>, bool)> {
    let mut pairs = vec![];
    let mut incomplete = false;
    for (key, row) in
        super::super::internal::scan_private_anywhere(app, DIRECTORY, &format!("{INDEX}{}/", hash(&owner)))
            .await
            .ok()?
    {
        match listed(app, root, owner, &key, &row).await {
            Some(Some((pair, bad))) => {
                pairs.push(pair);
                incomplete |= bad
            }
            Some(None) => (),
            None => incomplete = true,
        }
    }
    if incomplete {
        alert(&root.private_alert, owner, Alert::AuditFailure);
    }
    Some((pairs, incomplete))
}
pub(super) async fn handle(app: &App, root: &Gate, owner: &str, id: &str, f: Form) -> Option<Value> {
    if matches!(f.action.as_str(), "list" | "review" | "approve") {
        let (pairs, incomplete) = roster(app, root, owner).await?;
        if f.action == "list" {
            return Some(json!({"pairs":pairs,"incomplete":incomplete}));
        }
        if incomplete || root.allowed.iter().any(|a| a == owner) {
            return None;
        }
    }
    let mut g = root.pair(f.agent.as_deref()?, owner, f.skey.as_deref()?, f.client.as_deref().unwrap_or_default())?;
    let old = app.get_private(&g.agent, &g.slot()).await.ok()?;
    let v = version(&old);
    if f.action != "review" && f.version.as_ref() != Some(&v) {
        return None;
    }
    let previous = old.as_ref().and_then(|x| serde_json::from_slice::<Approval>(x).ok());
    let withdrawing = matches!(f.action.as_str(), "review-current" | "revoke");
    let (terms, membership) = if withdrawing {
        let a = previous?;
        if a.terms.agent != g.agent || a.terms.owner != owner || a.terms.skey != g.skey {
            return None;
        }
        if f.action == "revoke"
            && (f.pages.as_ref() != Some(&a.terms.pages)
                || f.client.as_ref() != Some(&a.terms.client)
                || f.jkt.as_ref() != Some(&a.terms.jkt)
                || f.expires != Some(a.terms.expires))
        {
            return None;
        }
        g.client = a.terms.client.clone();
        (a.terms, a.membership)
    } else {
        if !matches!(f.action.as_str(), "approve" | "review")
            || previous.is_some_and(|a| a.terms.expires > now_secs())
            || !crate::oauth::client::vault_loopback(&g.client, &g.scope())
        {
            return None;
        }
        let mut t = g.terms(f.jkt.as_deref()?, f.expires?);
        t.pages = f.pages?;
        if !t.pages.valid()
            || t.expires <= now_secs()
            || t.expires > now_secs() + TTL
            || !b64u_decode(&t.jkt).is_some_and(|v| v.len() == 32 && b64u(v) == t.jkt)
        {
            return None;
        }
        startup::owner_email(app, owner).await?;
        (t, g.membership(app).await?)
    };
    let digest = sha256(serde_json::to_vec(&("vault-read/v2", &terms, &v, &membership, withdrawing)).ok()?);
    let csrf = |minute: i64| oauth::device_csrf(app, id, &format!("{}:{minute}", hex::encode(digest)));
    let minute = now_secs() / 60;
    if matches!(f.action.as_str(), "review" | "review-current") {
        return Some(
            json!({"terms":terms,"version":v,"csrf":csrf(minute),"access":format!("Read only. Whole vault including channels and messages. Maximum 14 days. {SHARED_CALLER_WARNING}")}),
        );
    }
    let supplied = f.csrf?.into_bytes();
    if !(0..5).any(|i| crate::prims::ct_eq(&supplied, csrf(minute - i).as_bytes())) {
        return None;
    }
    if withdrawing {
        revoke(app, &g, old).await.then_some(Value::Null)
    } else {
        let epoch = super::super::server::auth_epoch(app, owner).await.ok()?;
        let account = app.account(owner).await.ok()?;
        if !crate::totp::enabled_for(app, &account).await.ok()? {
            return None;
        }
        PasswordApproval {
            digest: &hex::encode(digest),
            password: f.password.as_deref()?,
            factor: f.factor.as_deref(),
        }
        .verify(app, owner, &epoch, digest)
        .await
        .ok()?;
        if terms.expires <= now_secs() || g.membership(app).await? != membership {
            return None;
        }
        let a = Approval { terms, membership, sid: random_id(PREFIX, 16), request: None, issued: false };
        g.register(app, &a).await?;
        g.replace(app, old, &a).await?;
        Some(Value::Null)
    }
}

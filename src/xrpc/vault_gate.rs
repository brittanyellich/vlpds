//! Single-card pilot. Reserved sessions must also fail closed on feature rollback.
pub mod startup;
use super::{
    agent_phone::{OwnerAuthentication, PasswordApproval},
    cas::{Cond, Op},
    oauth, App,
};
use crate::{
    oauth::{
        store::{self, Session},
        util::{now_secs, random_id, sha256},
    },
    prims::{b64u, b64u_decode, hmac_sha256},
};
use axum::{
    extract::{rejection::JsonRejection, DefaultBodyLimit, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, LazyLock};
pub(crate) const SHARED_CALLER_WARNING: &str =
    "The key is held in my Mac user account, so any agent or compromised program on this Mac could copy it and use it from elsewhere until it is revoked or expires. Other agents on this Mac can use this access. The audit records which client read, not which agent asked.";
const KEY: &str = "vault-read/v1/approval";
const AUDIT: &str = "vault-read/v1/audit";
const TTL: i64 = 14 * 86400;
pub const PREFIX: &str = "ses-vault1-";

pub struct Gate {
    pub agent: String,
    pub owner: String,
    pub skey: String,
    pub client: String,
    pub audit_key: [u8; 32],
    pub private_alert: tokio::sync::mpsc::Sender<Alert>,
}
pub(super) static DROPPED: LazyLock<prometheus::IntCounter> = LazyLock::new(|| {
    prometheus::register_int_counter!("vlpds_vault_alerts_dropped_total", "Undelivered vault alerts").unwrap()
});

static ALERTS: LazyLock<prometheus::IntCounterVec> = LazyLock::new(|| {
    prometheus::register_int_counter_vec!(
        "vlpds_vault_alerts_total",
        "Vault notifications before delivery limits",
        &["category"]
    )
    .unwrap()
});
fn alert(tx: &tokio::sync::mpsc::Sender<Alert>, event: Alert) {
    ALERTS.with_label_values(&[event.name()]).inc();
    if tx.try_send(event).is_err() {
        dropped();
    }
}
pub(crate) fn dropped() {
    use std::sync::atomic::{AtomicI64, Ordering::Relaxed};
    static NEXT: AtomicI64 = AtomicI64::new(0);
    DROPPED.inc();
    let now = now_secs();
    let next = NEXT.load(Relaxed);
    if now >= next && NEXT.compare_exchange(next, now + 60, Relaxed, Relaxed).is_ok() {
        tracing::warn!(parent: None, "vault alert dropped");
    }
}

#[derive(Clone, Copy)]
pub enum Alert {
    Denied,
    AuditFailure,
    AdmissionLimit,
    NetworkChanged,
}
impl Alert {
    fn name(self) -> &'static str {
        match self {
            Self::Denied => "Denied",
            Self::AuditFailure => "AuditFailure",
            Self::AdmissionLimit => "AdmissionLimit",
            Self::NetworkChanged => "NetworkChanged",
        }
    }
}
#[derive(Serialize, Deserialize)]
struct Approval {
    terms: Terms,
    sid: String,
    request: Option<String>,
    issued: bool,
}
#[derive(Serialize, Deserialize, PartialEq)]
struct Terms {
    agent: String,
    owner: String,
    skey: String,
    client: String,
    jkt: String,
    action: String,
    expires: i64,
}
impl Gate {
    pub(super) fn uri(&self) -> String {
        format!("at:space/{}/ink.fieldnotes.vault/{}", self.owner, self.skey)
    }
    fn scope(&self) -> String {
        format!("atproto space:ink.fieldnotes.vault?authority={}&skey={}&action=read", self.owner, self.skey)
    }
    fn terms(&self, jkt: &str, expires: i64) -> Terms {
        Terms {
            agent: self.agent.clone(),
            owner: self.owner.clone(),
            skey: self.skey.clone(),
            client: self.client.clone(),
            jkt: jkt.into(),
            action: "read".into(),
            expires,
        }
    }
    async fn load(&self, app: &App, jkt: &str) -> Option<(Approval, Bytes)> {
        let raw = app.get_private(&self.agent, KEY).await.ok()??;
        let a: Approval = serde_json::from_slice(&raw).ok()?;
        let now = now_secs();
        (a.terms == self.terms(jkt, a.terms.expires)
            && a.terms.expires > now
            && a.terms.expires <= now + TTL
            && a.sid.starts_with(PREFIX))
        .then_some((a, raw))
    }
    async fn replace(&self, app: &App, old: Option<Bytes>, a: &Approval) -> Option<()> {
        let op = Op::put(KEY, Some(serde_json::to_vec(a).ok()?.into()));
        app.private_cas(&self.agent, vec![Cond::eq(KEY, old)], vec![op]).await.ok()?.applied.then_some(())
    }
    async fn check(&self, app: &App, s: &Session) -> Option<(Approval, Bytes)> {
        if s.did != self.agent
            || s.client_id != self.client
            || s.scope != self.scope()
            || s.token_scope != s.scope
            || !matches!(s.client_auth, crate::oauth::client::ClientAuth::None)
        {
            return None;
        }
        let (a, b) = self.load(app, &s.dpop_jkt).await?;
        (a.request.is_some() && a.request == s.request_id && a.sid == s.id && a.issued).then_some((a, b))
    }
}
pub(super) async fn par(app: &App, client: &str, scope: &str, jkt: &str, id: &str) -> Option<()> {
    let Some(g) = &app.config.vault_gate else { return Some(()) };
    if client != g.client {
        return Some(());
    }
    if scope != g.scope() {
        return None;
    }
    let (mut a, b) = g.load(app, jkt).await?;
    if a.request.is_some() || a.issued {
        return None;
    }
    a.request = Some(id.into());
    g.replace(app, Some(b), &a).await
}
pub(super) async fn bind(app: &App, s: &mut Session) -> Option<()> {
    let Some(g) = &app.config.vault_gate else { return Some(()) };
    if s.client_id != g.client {
        return (s.did != g.agent
            || !s.token_scope.split_whitespace().any(|p| p.starts_with("space:ink.fieldnotes.vault")))
        .then_some(());
    }
    let (mut a, b) = g.load(app, &s.dpop_jkt).await?;
    if a.issued
        || a.request.is_none()
        || a.request != s.request_id
        || s.did != g.agent
        || s.scope != g.scope()
        || s.token_scope != s.scope
    {
        return None;
    }
    a.issued = true;
    s.id = a.sid.clone();
    g.replace(app, Some(b), &a).await
}
pub(crate) async fn guard(app: &App, s: &Session) -> Option<Cond> {
    let (_, b) = app.config.vault_gate.as_ref()?.check(app, s).await?;
    Some(Cond::eq(KEY, Some(b)))
}

#[derive(Serialize, Deserialize)]
struct Entry {
    at: i64,
    reference: String,
    allowed: bool,
    operation: String,
}
impl Gate {
    // Finite pilot journal. Denials share one slot per minute. Never evict a live read.
    // Some(true) only after admission commits. None means the audit failed.
    async fn append(&self, app: &App, sid: &str, admission: Option<&Session>, operation: &str) -> Option<bool> {
        let allowed = admission.is_some();
        let closing = matches!(operation, "approval_revoked" | "grant_revoked");
        let reference = b64u(hmac_sha256(&self.audit_key, &[b"vault-read/v1", sid.as_bytes()]));
        for _ in 0..3 {
            let now = now_secs();
            let prior = app.get_private(&self.agent, AUDIT).await.ok()?;
            let mut rows: Vec<Entry> = match &prior {
                Some(b) => serde_json::from_slice(b).ok()?,
                None => vec![],
            };
            rows.retain(|r| r.at > now - 90 * 86400);
            if closing && rows.iter().any(|r| r.operation == operation && r.reference == reference) {
                return Some(allowed);
            }
            if !allowed
                && !closing
                && rows.iter().any(|r| !r.allowed && !r.operation.ends_with("_revoked") && r.at / 60 == now / 60)
            {
                return Some(allowed);
            }
            if rows.iter().filter(|r| r.allowed == allowed && r.operation.ends_with("_revoked") == closing).count()
                >= if allowed { 2048 } else { 256 }
            {
                if allowed {
                    alert(&self.private_alert, Alert::AdmissionLimit);
                    return Some(false);
                }
                return None;
            }
            rows.push(Entry { at: now, reference: reference.clone(), allowed, operation: operation.into() });
            let mut conds = vec![Cond::eq(AUDIT, prior)];
            if let Some(s) = admission {
                conds.push(guard(app, s).await?)
            }
            if app
                .private_cas(&self.agent, conds, vec![Op::put(AUDIT, Some(serde_json::to_vec(&rows).ok()?.into()))])
                .await
                .ok()?
                .applied
            {
                if !allowed && !closing {
                    alert(&self.private_alert, Alert::Denied);
                }
                return Some(allowed);
            }
            // Only a CAS conflict reaches here. Re-read approval and journal on every attempt.
        }
        None
    }
}
pub(super) async fn authorize(app: &App, s: &Session, path: &str, op: &str) -> bool {
    let Some(g) = &app.config.vault_gate else { return false };
    let operation = match op {
        "list_vaults" | "get_vault_info" | "list_pages" => op,
        #[cfg(feature = "mcp-vault-page")]
        "read_page" => op,
        _ => "other",
    };
    let allowed = operation != "other" && path == "/mcp" && g.check(app, s).await.is_some();
    if let Some(admitted) = g.append(app, &s.id, allowed.then_some(s), operation).await {
        return admitted;
    }
    alert(&g.private_alert, Alert::AuditFailure);
    false
}

// One rolling window across workers, refresh rotation and restarts. Spend
// before enqueue so concurrent calls cannot fill the private channel.
async fn claim_network(app: &App, g: &Gate, sid: &str, now: i64) -> Option<bool> {
    const BUDGET: &str = "vault-read/v1/network";
    let reference = b64u(hmac_sha256(&g.audit_key, &[b"vault-network/v1", sid.as_bytes()]));
    for _ in 0..3 {
        let prior = app.get_private(&g.agent, BUDGET).await.ok()?;
        let mut until: std::collections::BTreeMap<String, i64> = match &prior {
            Some(b) => serde_json::from_slice(b).ok()?,
            None => Default::default(),
        };
        until.retain(|_, end| *end > now);
        if until.contains_key(&reference) {
            return Some(false);
        }
        if until.len() >= 256 {
            return None;
        }
        until.insert(reference.clone(), now + 3600);
        let value = serde_json::to_vec(&until).ok()?;
        if app
            .private_cas(&g.agent, vec![Cond::eq(BUDGET, prior)], vec![Op::put(BUDGET, Some(value.into()))])
            .await
            .ok()?
            .applied
        {
            return Some(true);
        }
    }
    None
}

// Use the same trusted-proxy resolution as issuance. A move is advisory only.
// Do not replace the issuance address on rotation or include it in the alert.
pub(super) async fn network(app: &App, s: &Session, current: Option<std::net::IpAddr>) {
    let Some(g) = &app.config.vault_gate else { return };
    if !s.id.starts_with(PREFIX) || s.did != g.agent || s.client_id != g.client {
        return;
    }
    if let (Some(original), Some(current)) =
        (s.created_ip.as_deref().and_then(|ip| ip.parse::<std::net::IpAddr>().ok()), current)
    {
        if original.to_canonical() != current.to_canonical() {
            match claim_network(app, g, &s.id, now_secs()).await {
                Some(true) => alert(&g.private_alert, Alert::NetworkChanged),
                Some(false) => {}
                None => dropped(),
            }
        }
    }
}

#[cfg(test)]
mod closure;

pub(crate) fn start(app: &Arc<App>) {
    if app.config.vault_gate.is_none() {
        return;
    }
    let weak = Arc::downgrade(app);
    tokio::spawn(async move {
        loop {
            let Some(app) = weak.upgrade() else { break };
            let Some(g) = &app.config.vault_gate else { break };
            if g.purge(&app).await.is_none() {
                alert(&g.private_alert, Alert::AuditFailure);
            }
            drop(app);
            tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
        }
    });
}
impl Gate {
    async fn purge(&self, app: &App) -> Option<()> {
        let Some(raw) = app.get_private(&self.agent, AUDIT).await.ok()? else { return Some(()) };
        let mut rows: Vec<Entry> = serde_json::from_slice(&raw).ok()?;
        let count = rows.len();
        let cutoff = now_secs() - 90 * 86400;
        rows.retain(|r| r.at > cutoff);
        if rows.len() != count {
            app.private_cas(
                &self.agent,
                vec![Cond::eq(AUDIT, Some(raw))],
                vec![Op::put(AUDIT, Some(serde_json::to_vec(&rows).ok()?.into()))],
            )
            .await
            .ok()?
            .applied
            .then_some(())?;
        }
        Some(())
    }
}
pub(super) fn routes() -> Router<Arc<App>> {
    Router::new().route("/account/vault-read", post(handle)).layer(DefaultBodyLimit::max(4096))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Form {
    action: String,
    jkt: String,
    expires: i64,
    csrf: Option<String>,
    password: Option<String>,
    factor: Option<String>,
}
async fn handle(
    State(app): State<Arc<App>>,
    super::authn::Auth(auth): super::authn::Auth,
    headers: HeaderMap,
    body: Result<Json<Form>, JsonRejection>,
) -> Response {
    let cache = [(header::CACHE_CONTROL, "private, no-store")];
    let deny = || (StatusCode::FORBIDDEN, cache.clone()).into_response();
    let Some(g) = &app.config.vault_gate else { return deny() };
    let Ok(Json(f)) = body else { return deny() };
    if headers.get(header::ORIGIN).and_then(|h| h.to_str().ok()) != Some(app.config.public_url.trim_end_matches('/'))
        || headers.get("sec-fetch-site").is_some_and(|v| v != "same-origin")
    {
        return deny();
    }
    let Ok(owner) = super::agent_provisioning::active_owner(&app, &auth).await else { return deny() };
    let Some(id) = oauth::device_cookie_id(&headers) else { return deny() };
    let Ok(Some(device)) = store::get_device(&app, &id).await else { return deny() };
    if owner != g.owner
        || owner == g.agent
        || device.id != id
        || !oauth::device_accounts(&app, &device).await.iter().any(|(d, _)| d == &owner)
    {
        return deny();
    }
    let Ok(old) = app.get_private(&g.agent, KEY).await else { return deny() };
    // Show the actual stored key and expiry even after the client has exited.
    let terms = if f.action == "review-current" {
        let Some(a) = old.as_ref().and_then(|raw| serde_json::from_slice::<Approval>(raw).ok()) else { return deny() };
        if a.terms != g.terms(&a.terms.jkt, a.terms.expires) {
            return deny();
        }
        a.terms
    } else {
        g.terms(&f.jkt, f.expires)
    };
    let digest =
        sha256(serde_json::to_vec(&("vault-read/v1", &terms, sha256(old.as_deref().unwrap_or_default()))).unwrap());
    let csrf = oauth::device_csrf(&app, &id, &hex::encode(digest));
    if matches!(f.action.as_str(), "review" | "review-current") {
        return (
            cache,
            Json(serde_json::json!({"terms":terms,"csrf":csrf,"access":format!("Whole vault including channels and messages. {}",SHARED_CALLER_WARNING)})),
        )
            .into_response();
    }
    if f.csrf.as_ref() != Some(&csrf) {
        return deny();
    }
    // device_accounts above enforces the seven-day window and the current epoch.
    if f.action == "revoke" {
        if !revoke(&app, g, old).await {
            return deny();
        }
    } else {
        if f.action != "approve"
            || f.expires <= now_secs()
            || f.expires > now_secs() + TTL
            || !b64u_decode(&f.jkt).is_some_and(|v| v.len() == 32 && b64u(v) == f.jkt)
        {
            return deny();
        }
        let Ok(epoch) = super::server::auth_epoch(&app, &owner).await else { return deny() };
        let Ok(account) = app.account(&owner).await else { return deny() };
        if !matches!(crate::totp::enabled_for(&app, &account).await, Ok(true)) {
            return deny();
        }
        let proof = PasswordApproval {
            digest: &hex::encode(digest),
            password: f.password.as_deref().unwrap_or_default(),
            factor: f.factor.as_deref(),
        };
        if proof.verify(&app, &owner, &epoch, digest).await.is_err() {
            return deny();
        }
        let a = Approval { terms, sid: random_id(PREFIX, 16), request: None, issued: false };
        if g.replace(&app, old, &a).await.is_none() {
            return deny();
        }
    }
    (StatusCode::NO_CONTENT, cache).into_response()
}
pub(super) async fn withdrawal_audit_failure(app: &App, did: &str) {
    if let Some(g) = &app.config.vault_gate {
        if did == g.agent {
            alert(&g.private_alert, Alert::AuditFailure);
        }
    }
}

// Never keep authority alive because the receipt store failed.
pub(super) async fn closed(app: &App, did: &str, sid: &str, operation: &'static str) {
    let Some(g) = &app.config.vault_gate else { return };
    if did == g.agent && sid.starts_with(PREFIX) && g.append(app, sid, None, operation).await.is_none() {
        alert(&g.private_alert, Alert::AuditFailure);
    }
}

async fn revoke(app: &App, g: &Gate, old: Option<Bytes>) -> bool {
    let previous = old.as_deref().and_then(|b| serde_json::from_slice::<Approval>(b).ok());
    let applied = app
        .private_cas(&g.agent, vec![Cond::eq(KEY, old)], vec![Op::put(KEY, Some(random_id("revoked-", 16).into()))])
        .await
        .is_ok_and(|o| o.applied);
    if applied {
        if let Some(a) = previous {
            closed(app, &g.agent, &a.sid, "approval_revoked").await;
        }
    }
    applied
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn counts_full_and_closed_alert_drops() {
        let counter = ALERTS.with_label_values(&["Denied"]);
        let count = counter.get();
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        let before = DROPPED.get();
        alert(&tx, Alert::Denied);
        alert(&tx, Alert::AuditFailure);
        drop(rx);
        alert(&tx, Alert::Denied);
        assert!(DROPPED.get() >= before + 2);
        assert!(counter.get() >= count + 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn vault_gate_issuance_paths_and_immediate_revocation() {
        let (tx, mut alerts) = tokio::sync::mpsc::channel(8);
        let g = Arc::new(Gate {
            agent: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa".into(),
            owner: "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb".into(),
            client: "http://localhost".into(),
            skey: "demo".into(),
            audit_key: [8; 32],
            private_alert: tx,
        });
        let app = crate::server::build(crate::server::Config {
            vault_gate: Some(g.clone()),
            dev_mode: false,
            mcp_read_did: Some(g.agent.clone()),
            public_url: "https://pds.example".into(),
            spaces: true,
            ..Default::default()
        })
        .await
        .unwrap();
        assert!(startup::start(&app, tokio::sync::mpsc::channel(1).1).await.is_err());
        let jkt = b64u([1; 32]);
        let now = now_secs();
        let a = Approval { terms: g.terms(&jkt, now + 3600), sid: random_id(PREFIX, 16), request: None, issued: false };
        assert!(par(&app, &g.client, &g.scope(), &jkt, "req-test").await.is_none());
        g.replace(&app, None, &a).await.unwrap();
        assert!(par(&app, &g.client, &g.scope(), "wrong", "req-test").await.is_none());
        assert!(par(&app, &g.client, "atproto", &jkt, "req-test").await.is_none());
        par(&app, &g.client, &g.scope(), &jkt, "req-test").await.unwrap();
        assert!(par(&app, &g.client, &g.scope(), &jkt, "req-other").await.is_none());
        let mut s = Session {
            id: String::new(),
            did: g.agent.clone(),
            client_id: g.client.clone(),
            client_auth: crate::oauth::client::ClientAuth::None,
            dpop_jkt: "wrong".into(),
            scope: g.scope(),
            token_scope: g.scope(),
            created_at: now,
            updated_at: now,
            expires_at: now + 600,
            token_id: "tok-test".into(),
            refresh_gen: 0,
            refresh_salt: String::new(),
            device_id: None,
            request_id: Some("req-test".into()),
            auth_cred: None,
            space_collections: None,
            created_ip: None,
            ip: None,
        };
        assert!(bind(&app, &mut s).await.is_none());
        s.dpop_jkt = jkt.clone();
        bind(&app, &mut s).await.unwrap();
        assert!(bind(&app, &mut s).await.is_none());
        // More attempts than the entire admission budget must leave every slot free.
        for _ in 0..2049 {
            assert!(!authorize(&app, &s, "/mcp", "unknown_tool").await);
        }
        #[cfg(not(feature = "mcp-vault-page"))]
        assert!(!authorize(&app, &s, "/mcp", "read_page").await);
        let rows = app.get_private(&g.agent, AUDIT).await.ok().unwrap().unwrap();
        let rejected: Vec<Entry> = serde_json::from_slice(&rows).unwrap();
        let mut minutes = std::collections::HashSet::new();
        assert!(!rejected.is_empty());
        assert!(rejected.iter().all(|r| !r.allowed && r.operation == "other" && minutes.insert(r.at / 60)));
        let valid_tool = if cfg!(feature = "mcp-vault-page") { "read_page" } else { "list_pages" };
        assert!(authorize(&app, &s, "/mcp", valid_tool).await);
        for op in ["getRecord", "listRecords", "sync", "export", "getDelegationToken", "authorizeSpaceSync"] {
            assert!(!authorize(&app, &s, &format!("/xrpc/com.atproto.space.{op}"), "").await);
        }
        assert!(matches!(alerts.try_recv(), Ok(Alert::Denied)));
        let raw = app.get_private(&g.agent, AUDIT).await.ok().unwrap().unwrap();
        let log = std::str::from_utf8(&raw).unwrap();
        for private in [&s.id, &s.token_id, &s.did, &s.scope, &jkt] {
            assert!(!log.contains(private))
        }
        assert!(serde_json::from_slice::<Vec<Entry>>(&raw).unwrap().len() <= 3);
        // Warm the signature cache with an unexpired access JWT. Leave the
        // OAuth session untouched so only the approval can invalidate it.
        let session = Op::put(store::session_key(&s.id), Some(serde_json::to_vec(&s).unwrap().into()));
        assert!(app.private_cas(&s.did, vec![], vec![session]).await.ok().unwrap().applied);
        let jwt = crate::oauth::jose::ServerKey::derive(&app.config.jwt_secret)
            .sign(
                "at+jwt",
                &serde_json::json!({
                    "sub":s.did,"sid":s.id,"jti":s.token_id,"exp":s.expires_at,"iat":now,
                    "client_id":s.client_id,"scope":s.scope,"cnf":{"jkt":s.dpop_jkt}
                }),
            )
            .ok()
            .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(header::AUTHORIZATION, format!("DPoP {jwt}").parse().unwrap());
        let current = || oauth::vault_session(&app, &headers, &s.did, &s.client_id, &s.scope, None);
        assert!(current().await.is_some());
        let stale = guard(&app, &s).await.unwrap();
        assert!(revoke(&app, &g, app.get_private(&g.agent, KEY).await.ok().unwrap()).await);
        assert!(!authorize(&app, &s, "/mcp", valid_tool).await);
        assert!(guard(&app, &s).await.is_none());
        assert!(current().await.is_none());
        assert!(now_secs() < s.expires_at);
        assert!(store::put_session_if(&app, &s, store::SessionGuard::Row(serde_json::to_vec(&s).unwrap().into()))
            .await
            .is_err());
        assert!(
            !app.private_cas(&g.agent, vec![stale], vec![Op::put("unreachable", Some(Bytes::new()))])
                .await
                .ok()
                .unwrap()
                .applied
        );
        let mut replacement = a;
        replacement.sid = random_id(PREFIX, 16);
        replacement.issued = true;
        replacement.request = s.request_id.clone();
        g.replace(&app, app.get_private(&g.agent, KEY).await.ok().unwrap(), &replacement).await.unwrap();
        assert!(!authorize(&app, &s, "/mcp", valid_tool).await);
        s.id = replacement.sid;
        assert!(guard(&app, &s).await.is_some());
        while let Ok(event) = alerts.try_recv() {
            assert!(matches!(event, Alert::Denied));
        }
        let full: Vec<_> = (0..2048)
            .map(|_| Entry { at: now, reference: "opaque".into(), allowed: true, operation: valid_tool.into() })
            .collect();
        assert!(
            app.private_cas(&g.agent, vec![], vec![Op::put(AUDIT, Some(serde_json::to_vec(&full).unwrap().into()))])
                .await
                .ok()
                .unwrap()
                .applied
        );
        assert!(!authorize(&app, &s, "/mcp", valid_tool).await);
        assert!(matches!(alerts.try_recv(), Ok(Alert::AdmissionLimit)));
        assert!(alerts.try_recv().is_err());
        app.private_cas(&g.agent, vec![], vec![Op::put(AUDIT, Some(Bytes::from_static(b"broken")))])
            .await
            .ok()
            .unwrap();
        assert!(!authorize(&app, &s, "/mcp", valid_tool).await);
        assert!(matches!(alerts.try_recv(), Ok(Alert::AuditFailure)));
    }
}

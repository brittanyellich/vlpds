//! Private storage barrier for enrolled accounts. No routes are mounted.
//! This supplements the policy generation: even recreating an enrollment at
//! the same generation cannot reproduce its random incarnation. Never rebuild
//! a missing barrier on login. Call only after private enrollment verification.
//! All rows below live in the agent partition. A family marker is necessary
//! but never sufficient for access: normal grant and session checks still apply.
use crate::xrpc::{
    authn::Credentials,
    cas::{Cond, Op},
    App, XResult,
};
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use vlatproto::xrpc::XrpcError;

const KEY: &str = "agent-access/v1/barrier";
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    owner: String,
    agent: String,
    incarnation: [u8; 32],
    stopped: bool,
    // Preserve active barrier bytes and upgrade earlier barrier-only stops once.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    legacy_revoked: bool,
}

fn denied() -> XrpcError {
    XrpcError::auth("Agent access unavailable")
}

fn encode(row: &Row) -> XResult<Bytes> {
    serde_json::to_vec(row).map(Bytes::from).map_err(XrpcError::from_err)
}

async fn read(app: &App, agent: &str) -> XResult<(Bytes, Row)> {
    let raw = app.get_private(agent, KEY).await?.ok_or_else(denied)?;
    let row = decode(agent, &raw)?;
    Ok((raw, row))
}
fn decode(agent: &str, raw: &[u8]) -> XResult<Row> {
    let row: Row = serde_json::from_slice(raw).map_err(|_| denied())?;
    if row.agent != agent || !vlatproto::syntax::valid_did(&row.owner) || row.owner == agent {
        return Err(denied());
    }
    Ok(row)
}

/// Serialize session creation with enrollment and emergency stop. Keep this
/// check even if an operator later removes the pilot configuration.
pub(crate) async fn login_guard(app: &App, did: &str) -> XResult<Cond> {
    let raw = app.get_private(did, KEY).await?;
    if let Some(bytes) = &raw {
        if decode(did, bytes)?.stopped {
            return Err(denied());
        }
    }
    Ok(Cond::eq(KEY, raw))
}

/// Trusted provisioning only. Existing barriers, including stops, are immutable here.
pub(crate) fn initial_barrier(owner: &str, agent: &str) -> XResult<(Cond, Op)> {
    if !vlatproto::syntax::valid_did(owner) || !vlatproto::syntax::valid_did(agent) || owner == agent {
        return Err(denied());
    }
    let row = Row {
        owner: owner.into(),
        agent: agent.into(),
        incarnation: rand::random(),
        stopped: false,
        legacy_revoked: false,
    };
    Ok((Cond::eq(KEY, None), Op::put(KEY, Some(encode(&row)?))))
}

pub async fn initialize(app: &App, owner: &str, agent: &str) -> XResult<()> {
    let (condition, change) = initial_barrier(owner, agent)?;
    let result = app.private_cas(agent, vec![condition], vec![change]).await?;
    result.applied.then_some(()).ok_or_else(denied)
}

/// Never accept a client generation. Re-read ownership after every conflict.
/// The caller authenticates a current full owner session and checks CSRF.
pub async fn stop(app: &App, credentials: &Credentials, agent: &str) -> XResult<()> {
    let Credentials::Session { did } = credentials else { return Err(denied()) };
    stop_for_owner(app, did, agent, None).await
}

async fn stop_for_owner(app: &App, did: &str, agent: &str, expected: Option<[u8; 32]>) -> XResult<()> {
    loop {
        let (prior, mut row) = read(app, agent).await?;
        if row.owner != did || expected.is_some_and(|id| row.incarnation != id) {
            return Err(denied());
        }
        if row.stopped && row.legacy_revoked {
            return Ok(());
        }
        let mut changes = Vec::new();
        if !row.stopped {
            let event = format!("agent-access/v1/stops/{:032x}", rand::random::<u128>());
            let at =
                std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|_| denied())?.as_secs();
            let audit =
                crate::xrpc::agent_history::Stop { owner: did.into(), agent: agent.into(), at, action: "stop".into() };
            changes.push(Op::put(event, Some(Bytes::from(serde_json::to_vec(&audit).map_err(XrpcError::from_err)?))));
        }
        row.stopped = true;
        row.legacy_revoked = true;
        changes.push(Op::put(KEY, Some(encode(&row)?)));
        // A login may commit between sampling the clock and this CAS.
        // A terminal stop covers every family, including that racing login.
        changes.extend(crate::xrpc::server::revoke_all_ops(u64::MAX));
        if app.private_cas(agent, vec![Cond::eq(KEY, Some(prior))], changes).await?.applied {
            app.changes.account(agent);
            return Ok(());
        }
        tokio::task::yield_now().await;
    }
}

/// Offline storage operator only. Never expose this entry point over RPC.
/// Resolve the principal from durable enrollment rather than fabricating
/// session credentials. The completion marker is scoped to this incarnation.
pub async fn operator_stop(app: &App, agent: &str) -> XResult<serde_json::Value> {
    if !vlatproto::syntax::valid_did(agent) {
        return Err(denied());
    }
    let (_, prior) = read(app, agent).await?;
    complete_stop(app, &prior.owner, agent, prior.incarnation).await
}

// The account handler supplies the authenticated owner and reviewed incarnation.
// Do not resolve the caller from the target as the offline CLI does.
pub(crate) async fn complete_stop(
    app: &App,
    owner: &str,
    agent: &str,
    incarnation: [u8; 32],
) -> XResult<serde_json::Value> {
    use sha2::{Digest, Sha256};
    stop_for_owner(app, owner, agent, Some(incarnation)).await?;
    let (stopped, row) = read(app, agent).await?;
    if !row.stopped || !row.legacy_revoked || row.incarnation != incarnation || row.owner != owner {
        return Err(denied());
    }
    let reference = hex::encode(Sha256::digest(&stopped));
    let marker = "agent-access/v1/operator-stop-complete";
    let prior_marker = app.get_private(agent, marker).await?;
    if prior_marker.as_deref() != Some(reference.as_bytes()) {
        // A crash after the fence must never skip OAuth journal cleanup.
        crate::oauth::store::revoke_all_sessions(app, agent).await.map_err(|_| denied())?;
        if !app
            .private_cas(
                agent,
                vec![Cond::eq(KEY, Some(stopped)), Cond::eq(marker, prior_marker)],
                vec![Op::put(marker, Some(Bytes::copy_from_slice(reference.as_bytes())))],
            )
            .await?
            .applied
        {
            return Err(denied());
        }
    }
    Ok(serde_json::json!({"agent":agent,"status":"stopped","oauth":"revoked","reference":reference}))
}

/// Unlike approval, a stop retry must work after a partial cleanup.
pub(crate) async fn stop_incarnation(app: &App, agent: &str, owner: &str) -> XResult<[u8; 32]> {
    let (_, row) = read(app, agent).await?;
    (row.owner == owner).then_some(row.incarnation).ok_or_else(denied)
}

pub(crate) async fn review_barrier(app: &App, agent: &str, owner: &str) -> XResult<(Cond, [u8; 32])> {
    let (raw, row) = read(app, agent).await?;
    if row.owner != owner || row.stopped {
        return Err(denied());
    }
    Ok((Cond::eq(KEY, Some(raw)), row.incarnation))
}

/// Server-only snapshot captured at login start. Consume once at issuance.
pub struct Pending {
    agent: String,
    pub(crate) prior: Bytes,
}

pub async fn begin(app: &App, agent: &str) -> XResult<Pending> {
    let (prior, row) = read(app, agent).await?;
    if row.stopped {
        return Err(denied());
    }
    Ok(Pending { agent: agent.into(), prior })
}

pub(crate) fn key(family: u128) -> String {
    format!("agent-access/v1/families/{family:032x}")
}

/// Use a unique server-generated family identifier. A revoked marker remains
/// a tombstone, so a delayed issue cannot overwrite a connection revoke.
pub async fn issue(app: &App, pending: Pending, family: u128) -> XResult<()> {
    let name = key(family);
    let conditions = vec![Cond::eq(KEY, Some(pending.prior.clone())), Cond::eq(&name, None)];
    let result = app.private_cas(&pending.agent, conditions, vec![Op::put(name, Some(pending.prior))]).await?;
    result.applied.then_some(()).ok_or_else(denied)
}

/// Only after authorization for this specific connection.
pub async fn revoke_connection(app: &App, agent: &str, family: u128) -> XResult<()> {
    app.private_cas(agent, vec![], vec![Op::put(key(family), Some(Bytes::new()))]).await?;
    Ok(())
}

pub async fn check(app: &App, agent: &str, family: u128) -> XResult<()> {
    let (prior, row) = read(app, agent).await?;
    if row.stopped {
        return Err(denied());
    }
    let conditions = vec![Cond::eq(KEY, Some(prior.clone())), Cond::eq(key(family), Some(prior))];
    app.private_cas(agent, conditions, vec![]).await?.applied.then_some(()).ok_or_else(denied)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_mounted_fixture::common::TestServer;

    #[tokio::test]
    async fn offline_stop_without_review_config_finishes_interrupted_cleanup_once() {
        let s = TestServer::spawn().await;
        let app = &s.app;
        assert!(app.config.legacy_pilot.is_none());
        let agent = s.create_account("guarded").await.did;
        let owner = s.create_account("principal").await.did;
        assert!(operator_stop(app, &agent).await.is_err());
        initialize(app, &owner, &agent).await.map_err(|e| e.message).unwrap();
        let pending = begin(app, &agent).await.map_err(|e| e.message).unwrap();
        issue(app, pending, 7).await.map_err(|e| e.message).unwrap();
        let session = crate::oauth::store::session_key("synthetic");
        assert!(
            app.private_cas(&agent, vec![], vec![Op::put(&session, Some(Bytes::from_static(b"fixture")))])
                .await
                .map_err(|e| e.message)
                .unwrap()
                .applied
        );
        // Simulate losing the command after the durable stop but before OAuth cleanup.
        stop(app, &Credentials::Session { did: owner.clone() }, &agent).await.map_err(|e| e.message).unwrap();
        assert!(app.get_private(&agent, &session).await.map_err(|e| e.message).unwrap().is_some());
        let first = crate::agent_trace::checked(&[&agent, &owner, "synthetic", "fixture"], operator_stop(app, &agent))
            .await
            .map_err(|e| e.message)
            .unwrap();
        assert_eq!(first["status"], "stopped");
        assert!(app.get_private(&agent, &session).await.map_err(|e| e.message).unwrap().is_none());
        assert!(check(app, &agent, 7).await.is_err());
        assert!(login_guard(app, &agent).await.is_err());
        assert!(login_guard(app, &owner).await.is_ok());
        let epoch = crate::xrpc::auth_epoch(app, &agent).await.map_err(|e| e.message).unwrap();
        assert_eq!(operator_stop(app, &agent).await.map_err(|e| e.message).unwrap(), first);
        assert_eq!(epoch, crate::xrpc::auth_epoch(app, &agent).await.map_err(|e| e.message).unwrap());
        crate::server::shutdown(app).await;
    }

    #[test]
    fn invalid_owner_is_not_an_enrollment() {
        let agent = "did:web:agent.example";
        for owner in [agent, "invalid"] {
            let row = Row {
                agent: agent.into(),
                owner: owner.into(),
                incarnation: [1; 32],
                stopped: false,
                legacy_revoked: false,
            };
            assert!(decode(agent, &encode(&row).map_err(|e| e.message).unwrap()).is_err());
        }
    }

    #[tokio::test]
    async fn stop_between_begin_and_issue_is_final_and_idempotent() {
        let s = TestServer::spawn().await;
        let a = &s.create_account("guarded").await.did;
        let owner = s.create_account("principal").await.did;
        let auth = Credentials::Session { did: owner.clone() };
        initialize(&s.app, &owner, a).await.map_err(|e| e.message).unwrap();
        let pending = begin(&s.app, a).await.map_err(|e| e.message).unwrap();
        issue(&s.app, begin(&s.app, a).await.map_err(|e| e.message).unwrap(), 1).await.map_err(|e| e.message).unwrap();
        assert!(stop(&s.app, &Credentials::Session { did: a.clone() }, a).await.is_err());
        let (first, second) = tokio::join!(stop(&s.app, &auth, a), stop(&s.app, &auth, a));
        first.map_err(|e| e.message).unwrap();
        second.map_err(|e| e.message).unwrap();
        assert!(issue(&s.app, pending, 2).await.is_err());
        assert!(check(&s.app, a, 1).await.is_err());
        assert!(begin(&s.app, a).await.is_err());
        assert!(initialize(&s.app, &owner, a).await.is_err());
        crate::server::shutdown(&s.app).await;
    }

    #[tokio::test]
    async fn revoke_preserves_generation_but_recreation_invalidates_every_family() {
        let s = TestServer::spawn().await;
        let a = &s.create_account("subject").await.did;
        let owner = s.create_account("principal").await.did;
        initialize(&s.app, &owner, a).await.map_err(|e| e.message).unwrap();
        let pending = begin(&s.app, a).await.map_err(|e| e.message).unwrap();
        for id in [1, 2] {
            issue(&s.app, begin(&s.app, a).await.map_err(|e| e.message).unwrap(), id)
                .await
                .map_err(|e| e.message)
                .unwrap();
        }
        let generation = s.app.get_private(a, KEY).await.map_err(|e| e.message).unwrap();
        revoke_connection(&s.app, a, 1).await.map_err(|e| e.message).unwrap();
        assert_eq!(generation, s.app.get_private(a, KEY).await.map_err(|e| e.message).unwrap());
        assert!(check(&s.app, a, 1).await.is_err());
        assert!(issue(&s.app, begin(&s.app, a).await.map_err(|e| e.message).unwrap(), 1).await.is_err());
        check(&s.app, a, 2).await.map_err(|e| e.message).unwrap();
        s.app.private_cas(a, vec![], vec![Op::put(KEY, None)]).await.map_err(|e| e.message).unwrap();
        assert!(begin(&s.app, a).await.is_err());
        initialize(&s.app, &owner, a).await.map_err(|e| e.message).unwrap();
        assert!(check(&s.app, a, 2).await.is_err());
        assert!(issue(&s.app, pending, 3).await.is_err());
        crate::server::shutdown(&s.app).await;
    }
}

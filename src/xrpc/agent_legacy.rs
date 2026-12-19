//! Owner-controlled enrollment for existing local accounts. No route mounted.
//! Only a trusted operator configuration supplies the pilot pair and approved
//! SHA-256 of the host's Ed25519 SPKI. The controller must display all three,
//! bind the opaque request to the owner's session and enforce same-origin
//! confirmation. Enrollment never issues a session, consent or app grant.
use super::agent_host_proof::{HostPolicy, Purpose};
use super::{
    agent_binding::{observe, PairStatus},
    agent_provisioning::{active_owner, ACCOUNT_MARKER},
    authn::Credentials,
    cas::{Cond, Op},
    email2fa, internal, passkeys, server, signin, App, XResult,
};
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};
use vlatproto::xrpc::XrpcError;

pub(super) const KEY: &str = "agent-access/v1/legacy-owner";

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pilot {
    pub owner: String,
    pub agent: String,
    pub host_spki_sha256: [u8; 32],
}

/// Never deserialize a request from a form. Losing it requires starting over.
pub struct Request {
    pilot: Pilot,
    opened: Instant,
    owner_epoch: String,
    agent_epoch: String,
    id: [u8; 16],
}

fn deny() -> XrpcError {
    XrpcError::auth("Legacy enrollment unavailable")
}

/// The transport must authenticate key possession before providing the
/// peer SPKI. Never obtain it from a request field or forwarded header.
/// RFC 8410 Ed25519 SubjectPublicKeyInfo has a fixed 12-byte DER prefix.
const ED25519_PREFIX: &[u8] = &[0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];

fn pinned<'a>(configured: Option<&'a Pilot>, requested: &Pilot, authenticated_spki: &[u8]) -> XResult<&'a Pilot> {
    let approved = configured.ok_or_else(deny)?;
    if approved != requested
        || approved.host_spki_sha256 == [0; 32]
        || authenticated_spki.len() != 44
        || !authenticated_spki.starts_with(ED25519_PREFIX)
        || Sha256::digest(authenticated_spki)[..] != approved.host_spki_sha256
    {
        return Err(deny());
    }
    Ok(approved)
}

async fn eligible(app: &App, auth: &Credentials, pilot: &Pilot) -> XResult<()> {
    if pilot.owner == pilot.agent
        || pilot.host_spki_sha256 == [0; 32]
        || !vlatproto::syntax::valid_did(&pilot.agent)
        || !vlatproto::syntax::valid_did(&pilot.owner)
        || active_owner(app, auth).await? != pilot.owner
    {
        return Err(deny());
    }
    let account = internal::account_anywhere(app, &pilot.agent).await?;
    if account.status.is_some()
        || account.extra.contains_key(ACCOUNT_MARKER)
        || app.get_private(&pilot.agent, KEY).await?.is_some()
    {
        return Err(deny());
    }
    Ok(())
}

pub struct PendingEnrollment {
    request: Request,
    policy: HostPolicy,
    challenge: Bytes,
}

impl PendingEnrollment {
    pub fn challenge(&self) -> &[u8] {
        &self.challenge
    }
}

pub async fn begin(app: &App, auth: &Credentials, pilot: &Pilot, configured_spki: &[u8]) -> XResult<PendingEnrollment> {
    let p = pinned(app.config.legacy_pilot.as_ref(), pilot, configured_spki)?;
    let policy = HostPolicy::new(
        &p.owner,
        &p.agent,
        app.config.public_url.trim_end_matches('/'),
        configured_spki[12..].try_into().map_err(|_| deny())?,
        p.host_spki_sha256,
    )?;
    let request = begin_pinned(app, auth, p).await?;
    let challenge = policy.start(app, auth, Purpose::LegacyEnrollment, Sha256::digest(request.id).into()).await?;
    Ok(PendingEnrollment { request, policy, challenge })
}

async fn begin_pinned(app: &App, auth: &Credentials, pilot: &Pilot) -> XResult<Request> {
    eligible(app, auth, pilot).await?;
    Ok(Request {
        pilot: pilot.clone(),
        opened: Instant::now(),
        id: rand::random(),
        owner_epoch: server::auth_epoch(app, &pilot.owner).await?,
        agent_epoch: server::auth_epoch(app, &pilot.agent).await?,
    })
}

async fn prove(app: &App, req: &Request, password: &str, factor: Option<&str>) -> XResult<()> {
    fresh_account(app, &req.pilot.agent, &req.agent_epoch, password, factor).await
}

pub(super) async fn fresh_account(
    app: &App,
    agent: &str,
    epoch: &str,
    password: &str,
    factor: Option<&str>,
) -> XResult<()> {
    crate::ratelimit::check_with_ip(
        &[&crate::ratelimit::CREATE_SESSION_DAY, &crate::ratelimit::CREATE_SESSION_5MIN],
        agent,
        1,
    )?;
    crate::ratelimit::check(&[&crate::ratelimit::SIGN_IN_ACCOUNT], agent, 1)?;
    let account = internal::account_anywhere(app, agent).await?;
    // Fail closed for accounts requiring the interactive OAuth/passkey path.
    if account.status.is_some()
        || signin::prefs(app, agent).await?.oauth_only
        || passkeys::has_any(app, agent).await?
        || !server::verify_password(&account, password).await?
        || server::epoch_for_login(app, &account).await?.as_deref() != Some(epoch)
    {
        return Err(deny());
    }
    email2fa::check_second_factor(app, &account, factor, false, false).await?;
    Ok(())
}

/// Consume the request even on failure. Neither an existing agent session
/// nor a public endorsement substitutes for fresh account authentication.
pub async fn enroll(
    app: &App,
    auth: &Credentials,
    pending: PendingEnrollment,
    signature: &[u8],
    password: &str,
    factor: Option<&str>,
) -> XResult<()> {
    let PendingEnrollment { request, policy, .. } = pending;
    let purpose = Purpose::LegacyEnrollment;
    let digest = Sha256::digest(request.id).into();
    let proof = policy.verify(app, purpose, digest, signature).await?;
    let (peer, guard) = proof.into_guard(&policy, purpose, digest)?;
    let pilot = pinned(app.config.legacy_pilot.as_ref(), &request.pilot, &peer)?;
    enroll_pinned(app, auth, pilot, request, password, factor, guard).await
}

async fn enroll_pinned(
    app: &App,
    auth: &Credentials,
    pilot: &Pilot,
    req: Request,
    password: &str,
    factor: Option<&str>,
    guard: Cond,
) -> XResult<()> {
    if &req.pilot != pilot || req.opened.elapsed() >= Duration::from_secs(300) {
        return Err(deny());
    }
    eligible(app, auth, pilot).await?;
    prove(app, &req, password, factor).await?;
    let PairStatus::Verified { commit, record } = observe(app, &pilot.agent, &pilot.owner).await.status else {
        return Err(deny());
    };
    eligible(app, auth, pilot).await?;
    if server::auth_epoch(app, &pilot.owner).await? != req.owner_epoch {
        return Err(deny());
    }
    persist(app, req, commit.to_string(), record.to_string(), guard).await
}

async fn persist(app: &App, req: Request, commit: String, record: String, host_guard: Cond) -> XResult<()> {
    let p = &req.pilot;
    let (guard, barrier) = crate::agent_session_fence::initial_barrier(&p.owner, &p.agent)?;
    let receipt = serde_json::json!({"pilot":p,"request":hex::encode(req.id),"commit":commit,"endorsement":record});
    let conditions = vec![guard, host_guard, Cond::eq(KEY, None), server::auth_epoch_cond(&req.agent_epoch)];
    let changes =
        vec![barrier, super::agent_host_proof::consume_slot(), Op::put(KEY, Some(Bytes::from(receipt.to_string())))];
    if req.opened.elapsed() >= Duration::from_secs(300)
        || !app.private_cas(&p.agent, conditions, changes).await?.applied
    {
        return Err(deny());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_mounted_fixture::common::TestServer;

    fn spki() -> Vec<u8> {
        [ED25519_PREFIX, &[1; 32]].concat()
    }

    #[test]
    fn rejects_unpinned_or_malformed_peer_even_with_matching_request() {
        let pilot = configured();
        let mut other = spki();
        other[43] ^= 1;
        assert!(pinned(Some(&pilot), &pilot, &other).is_err());
        assert!(pinned(Some(&pilot), &pilot, &[]).is_err());
        let malformed = Pilot { host_spki_sha256: Sha256::digest([1; 44]).into(), ..pilot };
        assert!(pinned(Some(&malformed), &malformed, &[1; 44]).is_err());
    }

    fn configured() -> Pilot {
        Pilot {
            owner: "did:web:owner.example".into(),
            agent: "did:web:agent.example".into(),
            host_spki_sha256: Sha256::digest(spki()).into(),
        }
    }

    #[test]
    fn exact_tuple_required_and_disabled_by_default() {
        let pilot = configured();
        assert!(pinned(None, &pilot, &spki()).is_err());
        assert!(pinned(Some(&pilot), &pilot, &spki()).is_ok());
        let zero = Pilot { host_spki_sha256: [0; 32], ..pilot };
        assert!(pinned(Some(&zero), &zero, &spki()).is_err());
    }

    #[test]
    fn refuses_owner_mismatch() {
        let requested = Pilot { owner: "did:web:other.example".into(), ..configured() };
        assert!(pinned(Some(&configured()), &requested, &spki()).is_err());
    }

    #[test]
    fn refuses_agent_mismatch() {
        let requested = Pilot { agent: "did:web:other.example".into(), ..configured() };
        assert!(pinned(Some(&configured()), &requested, &spki()).is_err());
    }

    #[test]
    fn refuses_host_mismatch() {
        let requested = Pilot { host_spki_sha256: [2; 32], ..configured() };
        assert!(pinned(Some(&configured()), &requested, &spki()).is_err());
    }

    #[tokio::test]
    async fn owner_and_host_are_bound_and_unsigned_pair_cannot_enroll() {
        let s = TestServer::spawn().await;
        crate::ratelimit::test_request(async {
            let owner = s.create_account("principal").await;
            let agent = s.create_account("subject").await;
            let auth = Credentials::Session { did: owner.did.clone() };
            let pilot = Pilot { owner: owner.did, agent: agent.did.clone(), host_spki_sha256: [1; 32] };
            let start = || begin_pinned(&s.app, &auth, &pilot);
            assert!(begin_pinned(&s.app, &Credentials::Session { did: agent.did.clone() }, &pilot).await.is_err());
            let req = start().await.map_err(|e| e.message).unwrap();
            assert!(prove(&s.app, &req, "wrong", None).await.is_err());
            prove(&s.app, &req, &agent.password, None).await.map_err(|e| e.message).unwrap();

            assert!(begin(&s.app, &auth, &pilot, &spki()).await.is_err());

            assert!(enroll_pinned(&s.app, &auth, &pilot, req, &agent.password, None, Cond::eq("fixture", None))
                .await
                .is_err());
            assert!(s.app.get_private(&agent.did, KEY).await.map_err(|e| e.message).unwrap().is_none());
        })
        .await;
        crate::server::shutdown(&s.app).await;
    }

    #[tokio::test]
    async fn commit_is_create_only_and_atomic_with_barrier() {
        let s = TestServer::spawn().await;
        let pilot = Pilot {
            owner: s.create_account("principal").await.did,
            agent: s.create_account("subject").await.did,
            host_spki_sha256: [1; 32],
        };
        let auth = Credentials::Session { did: pilot.owner.clone() };
        let start = || begin_pinned(&s.app, &auth, &pilot);
        let save = |req| persist(&s.app, req, "commit".into(), "record".into(), Cond::eq("fixture", None));
        let mut expired = start().await.map_err(|e| e.message).unwrap();
        expired.opened -= Duration::from_secs(301);
        assert!(save(expired).await.is_err());
        let before = super::super::server::scan_private(&s.app, &pilot.agent, "").await.map_err(|e| e.message).unwrap();
        let first = start().await.map_err(|e| e.message).unwrap();
        let second = start().await.map_err(|e| e.message).unwrap();
        let (a, b) = tokio::join!(save(first), save(second));
        assert_ne!(a.is_ok(), b.is_ok());
        let mut after =
            super::super::server::scan_private(&s.app, &pilot.agent, "").await.map_err(|e| e.message).unwrap();
        after.retain(|(name, _)| name != KEY && name != "agent-access/v1/barrier");
        assert!(before == after, "enrollment must not create sessions, consent or grants");
        assert!(start().await.is_err());
        assert!(crate::agent_session_fence::begin(&s.app, &pilot.agent).await.is_ok());
        let raw = s.app.get_private(&pilot.agent, KEY).await.map_err(|e| e.message).unwrap().unwrap();
        let value: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(value["pilot"], serde_json::to_value(&pilot).unwrap());
        crate::server::shutdown(&s.app).await;
    }
}

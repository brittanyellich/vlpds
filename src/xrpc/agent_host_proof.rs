//! Internal owner-initiated host proof transport. No HTTP route or token
//! issuance. The controller supplies the immutable operator policy, never
//! values deserialized from the host. The only host input is a signature.
//! One private slot per agent bounds pending state and survives restarts.
use super::{
    agent_provisioning::active_owner,
    authn::Credentials,
    cas::{Cond, Op},
    internal,
    server::now_secs,
    App, XResult,
};
use bytes::Bytes;
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use vlatproto::xrpc::XrpcError;

const SLOT: &str = "agent-access/v1/host-request";
pub(super) fn consume_slot() -> Op {
    Op::put(SLOT, None)
}
const TTL: u64 = 300;
const DOMAIN: &str = "agent-host-proof/v1";
const PREFIX: &[u8] = &[0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];

/// Construct once from reviewed server configuration. No HTTP extractor.
/// The key is the raw 32-byte Ed25519 public key. The pin hashes its DER SPKI.
pub struct HostPolicy {
    owner: String,
    agent: String,
    issuer: String,
    key: [u8; 32],
    pin: [u8; 32],
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Purpose {
    LegacyEnrollment,
    ChatParticipant,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Terms {
    domain: String,
    issuer: String,
    owner: String,
    agent: String,
    pin: [u8; 32],
    purpose: Purpose,
    nonce: [u8; 32],
    commitment: [u8; 32],
    created: u64,
    expires: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Slot {
    terms: Terms,
    verified: bool,
}

/// Only returned to the winning verifier. This is proof of host possession,
/// never owner approval. Recheck slot identity and expiry at decision time.
pub struct VerifiedHost {
    spki: [u8; 44],
    slot: Bytes,
}

impl VerifiedHost {
    /// Rebind to the exact decision input. Include the returned condition
    /// in the agent-partition write. The verified slot stays occupied until
    /// expiry to prevent a second request from replacing a reviewed one.
    pub fn into_guard(self, policy: &HostPolicy, purpose: Purpose, commitment: [u8; 32]) -> XResult<([u8; 44], Cond)> {
        let slot: Slot = serde_json::from_slice(&self.slot).map_err(|_| deny())?;
        let t = slot.terms;
        if !slot.verified
            || t.agent != policy.agent
            || t.owner != policy.owner
            || t.issuer != policy.issuer
            || t.pin != policy.pin
            || t.purpose != purpose
            || t.commitment != commitment
            || !(t.created..t.expires).contains(&now_secs())
        {
            return Err(deny());
        }
        Ok((self.spki, Cond::eq(SLOT, Some(self.slot))))
    }
}

fn deny() -> XrpcError {
    XrpcError::auth("Host request unavailable")
}
fn encode(value: &impl Serialize) -> XResult<Bytes> {
    serde_json::to_vec(value).map(Bytes::from).map_err(XrpcError::from_err)
}
pub(super) fn spki(key: &[u8; 32]) -> [u8; 44] {
    let mut result = [0; 44];
    result[..12].copy_from_slice(PREFIX);
    result[12..].copy_from_slice(key);
    result
}

impl HostPolicy {
    pub fn new(owner: &str, agent: &str, issuer: &str, key: [u8; 32], pin: [u8; 32]) -> XResult<Self> {
        if owner == agent
            || !vlatproto::syntax::valid_did(owner)
            || !vlatproto::syntax::valid_did(agent)
            || key == [0; 32]
            || Sha256::digest(spki(&key))[..] != pin
            || !reqwest::Url::parse(issuer)
                .is_ok_and(|u| u.scheme() == "https" && u.origin().ascii_serialization() == issuer)
        {
            return Err(deny());
        }
        Ok(Self { owner: owner.into(), agent: agent.into(), issuer: issuer.into(), key, pin })
    }

    /// The authenticated controller commits to canonical request bytes:
    /// client, redirect, audience, permissions, pickup commitment and binding
    /// generation. Keep those immutable bytes for phone review. Never sign
    /// data selected by an unauthenticated caller.
    pub async fn start(&self, app: &App, auth: &Credentials, purpose: Purpose, commitment: [u8; 32]) -> XResult<Bytes> {
        self.start_guarded(app, auth, purpose, commitment, vec![], vec![]).await
    }

    // Commit any companion review and its guards in the same agent CAS.
    pub(super) async fn start_guarded(
        &self,
        app: &App,
        auth: &Credentials,
        purpose: Purpose,
        commitment: [u8; 32],
        guards: Vec<Cond>,
        ops: Vec<Op>,
    ) -> XResult<Bytes> {
        if active_owner(app, auth).await? != self.owner {
            return Err(deny());
        }
        self.commit_start(app, purpose, commitment, guards, ops, None).await
    }

    pub(super) async fn start_ticket(
        &self,
        app: &App,
        permit: super::agent_phone::ticket::Permit,
        commitment: [u8; 32],
        guards: Vec<Cond>,
        ops: Vec<Op>,
    ) -> XResult<Bytes> {
        self.commit_start(app, Purpose::ChatParticipant, commitment, guards, ops, Some(permit)).await
    }
    async fn commit_start(
        &self,
        app: &App,
        purpose: Purpose,
        commitment: [u8; 32],
        mut guards: Vec<Cond>,
        mut ops: Vec<Op>,
        permit: Option<super::agent_phone::ticket::Permit>,
    ) -> XResult<Bytes> {
        if commitment == [0; 32] || internal::account_anywhere(app, &self.agent).await?.status.is_some() {
            return Err(deny());
        }
        let barrier = if purpose == Purpose::ChatParticipant {
            Some(crate::agent_session_fence::review_barrier(app, &self.agent, &self.owner).await?.0)
        } else {
            None
        };
        let prior = app.get_private(&self.agent, SLOT).await?;
        let created = now_secs();
        if let Some(raw) = &prior {
            let old: Slot = serde_json::from_slice(raw).map_err(|_| deny())?;
            if old.terms.expires > created {
                return Err(deny());
            }
        }
        let terms = Terms {
            domain: DOMAIN.into(),
            owner: self.owner.clone(),
            agent: self.agent.clone(),
            issuer: self.issuer.clone(),
            purpose,
            pin: self.pin,
            nonce: rand::random(),
            commitment,
            created,
            expires: created.checked_add(TTL).ok_or_else(deny)?,
        };
        let challenge = encode(&terms)?;
        let slot = encode(&Slot { terms, verified: false })?;
        guards.push(Cond::eq(SLOT, prior));
        guards.extend(barrier);
        ops.push(Op::put(SLOT, Some(slot)));
        if let Some(permit) = permit {
            let (guard, op) = permit.consume(app, &self.owner, &self.agent).await?;
            guards.push(guard);
            ops.push(op);
        }
        if !app.private_cas(&self.agent, guards, ops).await?.applied {
            return Err(deny());
        }
        Ok(challenge)
    }

    /// Recheck the verified slot in the decision transaction.
    pub(super) async fn consume_chat(&self, app: &App, commitment: [u8; 32]) -> XResult<(Cond, Op)> {
        let raw = app.get_private(&self.agent, SLOT).await?.ok_or_else(deny)?;
        let proof = VerifiedHost { spki: spki(&self.key), slot: raw };
        let (_, guard) = proof.into_guard(self, Purpose::ChatParticipant, commitment)?;
        Ok((guard, consume_slot()))
    }

    pub async fn verify(
        &self,
        app: &App,
        purpose: Purpose,
        commitment: [u8; 32],
        signature: &[u8],
    ) -> XResult<VerifiedHost> {
        let (proof, guard, op) = self.prepare_verify(app, purpose, commitment, signature).await?;
        if !app.private_cas(&self.agent, vec![guard], vec![op]).await?.applied {
            return Err(deny());
        }
        Ok(proof)
    }

    pub(super) async fn prepare_verify(
        &self,
        app: &App,
        purpose: Purpose,
        commitment: [u8; 32],
        signature: &[u8],
    ) -> XResult<(VerifiedHost, Cond, Op)> {
        let prior = app.get_private(&self.agent, SLOT).await?.ok_or_else(deny)?;
        let mut slot: Slot = serde_json::from_slice(&prior).map_err(|_| deny())?;
        let t = &slot.terms;
        if slot.verified
            || t.domain != DOMAIN
            || t.owner != self.owner
            || t.agent != self.agent
            || t.issuer != self.issuer
            || t.pin != self.pin
            || t.purpose != purpose
            || t.commitment != commitment
            || t.expires.checked_sub(t.created) != Some(TTL)
            || !(t.created..t.expires).contains(&now_secs())
        {
            return Err(deny());
        }
        UnparsedPublicKey::new(&ED25519, self.key).verify(&encode(t)?, signature).map_err(|_| deny())?;
        slot.verified = true;
        let next = encode(&slot)?;
        Ok((
            VerifiedHost { spki: spki(&self.key), slot: next.clone() },
            Cond::eq(SLOT, Some(prior)),
            Op::put(SLOT, Some(next)),
        ))
    }
}

#[cfg(test)]
pub(super) fn chat_fixture(owner: &str, agent: &str, pin: [u8; 32], commitment: [u8; 32]) -> Bytes {
    let created = 1_700_000_000;
    encode(&Terms {
        domain: DOMAIN.into(),
        issuer: "https://pds.example".into(),
        owner: owner.into(),
        agent: agent.into(),
        pin,
        purpose: Purpose::ChatParticipant,
        nonce: [5; 32],
        commitment,
        created,
        expires: created + TTL,
    })
    .map_err(|e| e.message)
    .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_mounted_fixture::common::TestServer;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    #[tokio::test]
    async fn correct_public_key_without_possession_is_insufficient() {
        let s = TestServer::spawn().await;
        let owner = s.create_account("principal").await.did;
        let agent = s.create_account("subject").await.did;
        let host = Ed25519KeyPair::from_seed_unchecked(&[1; 32]).unwrap();
        let other = Ed25519KeyPair::from_seed_unchecked(&[2; 32]).unwrap();
        let key = host.public_key().as_ref().try_into().unwrap();
        let pin = Sha256::digest(spki(&key)).into();
        let policy = HostPolicy::new(&owner, &agent, "https://pds.example", key, pin).map_err(|e| e.message).unwrap();
        let purpose = Purpose::LegacyEnrollment;
        let auth = Credentials::Session { did: owner };

        assert!(policy.start(&s.app, &Credentials::Session { did: agent.clone() }, purpose, [3; 32]).await.is_err());
        let challenge = policy.start(&s.app, &auth, purpose, [3; 32]).await.map_err(|e| e.message).unwrap();
        assert!(policy.start(&s.app, &auth, purpose, [3; 32]).await.is_err());
        assert!(policy.verify(&s.app, purpose, [3; 32], &spki(&key)).await.is_err());
        assert!(policy.verify(&s.app, purpose, [3; 32], other.sign(&challenge).as_ref()).await.is_err());
        let signature = host.sign(&challenge);
        assert!(policy.verify(&s.app, Purpose::ChatParticipant, [3; 32], signature.as_ref()).await.is_err());
        assert!(policy.verify(&s.app, purpose, [4; 32], signature.as_ref()).await.is_err());
        let submit = || policy.verify(&s.app, purpose, [3; 32], signature.as_ref());
        let (a, b) = tokio::join!(submit(), submit());
        assert_ne!(a.is_ok(), b.is_ok());
        let proof = a.or(b).map_err(|e| e.message).unwrap();
        let (peer, guard) = proof.into_guard(&policy, purpose, [3; 32]).map_err(|e| e.message).unwrap();
        assert_eq!(peer, spki(&key));
        assert!(s.app.private_cas(&agent, vec![guard], vec![]).await.map_err(|e| e.message).unwrap().applied);
        assert!(submit().await.is_err());
        crate::server::shutdown(&s.app).await;
    }
}

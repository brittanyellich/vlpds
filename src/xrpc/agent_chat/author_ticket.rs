//! Internal author-side settlement. Owner admission and external authority
//! checks belong to the integration that constructs an admitted ticket.
use super::{credentials::MESSAGE, valid_id};
use crate::{
    space::repo::{SpaceAck, SpaceOp, SpaceWrite},
    xrpc::{space, App, XResult, XrpcError},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use vlatproto::{cbor::JsonValue, cid::Cid, tid::Tid};
use vlsync_store::segment::Mutation;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorizationSource {
    BrowserOwner,
    Mcp,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatTicketIdentity {
    pub id: String,
    pub owner: String,
    pub grant_owner: String,
    pub source: AuthorizationSource,
    pub issuer: String,
    pub resource: String,
    pub client: String,
    pub grant: String,
    pub generation: [u8; 32],
    pub author: String,
    pub space: String,
    pub room_id: String,
    pub message_id: String,
    pub record_digest: [u8; 32],
}

/// Independent inputs from the authenticated room/send and the exact
/// currently authorized durable grant. Never derive these from a ticket
/// supplied for recovery or from the proposed ticket itself.
#[derive(Clone, Copy)]
pub(crate) struct ChatTicketAuthorization<'a> {
    pub owner: &'a str,
    pub grant_owner: &'a str,
    pub source: AuthorizationSource,
    pub issuer: &'a str,
    pub resource: &'a str,
    pub client: &'a str,
    pub grant: &'a str,
    pub generation: [u8; 32],
    pub author: &'a str,
    pub space: &'a str,
    pub room_id: &'a str,
    pub message_id: &'a str,
    pub record_digest: [u8; 32],
}

/// This value may be constructed only by the trusted owner admission path
/// upon its successful durable ACK. Rehydrated identities are for read/fence.
pub struct AdmittedChatTicket(ChatTicketIdentity);

impl AdmittedChatTicket {
    pub(crate) fn from_acknowledged_admission(
        identity: ChatTicketIdentity,
        authorization: &ChatTicketAuthorization<'_>,
    ) -> XResult<Self> {
        identity.validate_authorization(authorization)?;
        Ok(Self(identity))
    }
}

impl ChatTicketIdentity {
    pub(crate) fn validate_authorization(&self, authorization: &ChatTicketAuthorization<'_>) -> XResult<()> {
        self.target()?;
        if self.owner != authorization.owner
            || self.grant_owner != authorization.grant_owner
            || self.source != authorization.source
            || self.issuer != authorization.issuer
            || self.resource != authorization.resource
            || self.client != authorization.client
            || self.grant != authorization.grant
            || self.generation != authorization.generation
            || self.author != authorization.author
            || self.space != authorization.space
            || self.room_id != authorization.room_id
            || self.message_id != authorization.message_id
            || self.record_digest != authorization.record_digest
        {
            return Err(XrpcError::auth("Chat ticket does not match current send authorization"));
        }
        Ok(())
    }

    fn target(&self) -> XResult<space::Space> {
        let space = space::Space::parse(&self.space)?;
        if self.id.len() != 32
            || !self.id.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            || !vlatproto::syntax::valid_did(&self.author)
            || self.author.len() > 256
            || self.owner.len() > 256
            || self.owner != space.authority
            || self.space.len() > 2048
            || self.space != space.uri
            || !valid_id(&self.room_id)
            || !valid_id(&self.message_id)
            || [&self.issuer, &self.resource, &self.client, &self.grant]
                .into_iter()
                .any(|value| value.is_empty() || value.len() > 2048 || value.chars().any(char::is_control))
            || &self.grant_owner
                != match self.source {
                    AuthorizationSource::BrowserOwner => &self.author,
                    AuthorizationSource::Mcp => &self.owner,
                }
        {
            return Err(XrpcError::bad("InvalidChatTicket", "Invalid Chat ticket identity"));
        }
        Ok(space)
    }

    pub fn key(&self) -> Vec<u8> {
        crate::state::chat_ticket_key(&self.author, &self.id)
    }

    pub fn commitment(&self) -> [u8; 32] {
        let mut digest = Sha256::new();
        digest.update(b"vlpds-chat-author-ticket/v1\0");
        digest.update(serde_json::to_vec(self).expect("bounded ticket identity is serializable"));
        digest.finalize().into()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChatTicketOutcome {
    Appended { cid: Cid, rev: Tid },
    Existing { cid: Cid },
    Conflict,
    Fenced,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChatTicketObservation {
    Terminal(ChatTicketOutcome),
    Pending,
    Absent,
}

impl ChatTicketOutcome {
    pub fn mutation(self, identity: &ChatTicketIdentity) -> Mutation {
        let mut bytes = Vec::with_capacity(74);
        bytes.push(1);
        bytes.extend_from_slice(&identity.commitment());
        match self {
            Self::Fenced => bytes.push(0),
            Self::Conflict => bytes.push(2),
            Self::Existing { .. } => bytes.push(3),
            Self::Appended { cid, rev } => {
                bytes.push(1);
                bytes.extend_from_slice(&cid.digest);
                bytes.extend_from_slice(&rev.0.to_be_bytes());
            }
        }
        Mutation { key: identity.key().into(), val: Some(bytes.into()) }
    }

    pub fn decode(raw: &[u8], identity: &ChatTicketIdentity) -> Option<Self> {
        let (version, raw) = raw.split_first()?;
        let (commitment, raw) = raw.split_at_checked(32)?;
        if *version != 1 || commitment != identity.commitment() {
            return None;
        }
        match raw {
            [0] => Some(Self::Fenced),
            [2] => Some(Self::Conflict),
            [3] => Some(Self::Existing {
                cid: Cid { codec: vlatproto::cid::CODEC_DAG_CBOR, digest: identity.record_digest },
            }),
            [1, body @ ..] if body.len() == 40 => {
                let (digest, rev) = body.split_at(32);
                let digest = <[u8; 32]>::try_from(digest).ok()?;
                let rev = Tid(u64::from_be_bytes(rev.try_into().ok()?));
                (digest == identity.record_digest && rev.0 != 0)
                    .then_some(Self::Appended { cid: Cid { codec: vlatproto::cid::CODEC_DAG_CBOR, digest }, rev })
            }
            _ => None,
        }
    }
}

pub enum Action {
    Append(SpaceWrite),
    Fence,
    Read,
}

/// Fields are private so only the checked internal entrypoints make work.
pub struct Work {
    identity: ChatTicketIdentity,
    action: Action,
    partition: Arc<crate::partition::Partition>,
}

impl Work {
    #[cfg(test)]
    pub(crate) fn fixture(
        identity: ChatTicketIdentity,
        partition: Arc<crate::partition::Partition>,
        text: Option<&str>,
        fence: bool,
    ) -> Self {
        identity.target().map_err(|error| error.error).unwrap();
        let action = match text {
            Some(text) => {
                Action::Append(prepared_message(&identity.message_id, text).map_err(|error| error.error).unwrap())
            }
            None if fence => Action::Fence,
            None => Action::Read,
        };
        Self { identity, action, partition }
    }

    pub fn key(&self) -> Vec<u8> {
        self.identity.key()
    }

    pub fn path(&self) -> Option<String> {
        match &self.action {
            Action::Append(write) => Some(write.path()),
            _ => None,
        }
    }

    pub fn into_parts(self) -> (ChatTicketIdentity, Action, Arc<crate::partition::Partition>) {
        (self.identity, self.action, self.partition)
    }
}

fn prepared_message(message_id: &str, text: &str) -> XResult<SpaceWrite> {
    if !valid_id(message_id) || text.trim().is_empty() || text.chars().count() > 4096 {
        return Err(XrpcError::bad("InvalidChatMessage", "Invalid Chat message"));
    }
    crate::xrpc::repo::check_rkey_slur(Some(message_id))?;
    let json = serde_json::to_vec(&serde_json::json!({"$type": MESSAGE, "text": text})).map_err(XrpcError::from_err)?;
    let mut record = JsonValue::parse(&json).map_err(XrpcError::from_err)?;
    let (cid, bytes, blobs, _, _) =
        crate::xrpc::repo::encode_record(&mut record, MESSAGE, message_id, Some(false), None)?;
    Ok(SpaceWrite::Create { collection: MESSAGE.into(), rkey: message_id.into(), cid, bytes, blobs })
}

pub(crate) fn canonical_record_digest(message_id: &str, text: &str) -> XResult<[u8; 32]> {
    let SpaceWrite::Create { bytes, .. } = prepared_message(message_id, text)? else { unreachable!() };
    Ok(Sha256::digest(bytes).into())
}

pub(crate) async fn append_guarded_chat(
    app: &App,
    ticket: &AdmittedChatTicket,
    text: &str,
) -> XResult<ChatTicketOutcome> {
    let identity = &ticket.0;
    let write = prepared_message(&identity.message_id, text)?;
    let SpaceWrite::Create { cid, bytes, .. } = &write else { unreachable!() };
    if <[u8; 32]>::from(Sha256::digest(bytes)) != identity.record_digest || cid.digest != identity.record_digest {
        return Err(XrpcError::bad("InvalidChatTicket", "Chat message does not match its ticket"));
    }
    terminal(run(app, identity, Action::Append(write)).await?)
}

pub(crate) async fn fence_guarded_chat(app: &App, identity: &ChatTicketIdentity) -> XResult<ChatTicketOutcome> {
    terminal(run(app, identity, Action::Fence).await?)
}

pub(crate) async fn read_guarded_chat(app: &App, identity: &ChatTicketIdentity) -> XResult<ChatTicketObservation> {
    run(app, identity, Action::Read).await
}

fn unresolved() -> XrpcError {
    XrpcError::unavailable("ChatTicketUnresolved", "Chat ticket outcome is unresolved")
}

fn terminal(observation: ChatTicketObservation) -> XResult<ChatTicketOutcome> {
    match observation {
        ChatTicketObservation::Terminal(outcome) => Ok(outcome),
        _ => Err(unresolved()),
    }
}

async fn run(app: &App, identity: &ChatTicketIdentity, action: Action) -> XResult<ChatTicketObservation> {
    let target = identity.target()?;
    let partition = app.partition(&identity.author).map_err(|_| unresolved())?;
    let op = SpaceOp::ChatTicket {
        work: Box::new(Work { identity: identity.clone(), action, partition: partition.clone() }),
    };
    let result = space::submit_space_once(app, &identity.author, &target, op).await;
    if !app.partition(&identity.author).is_ok_and(|current| Arc::ptr_eq(&partition, &current)) {
        return Err(unresolved());
    }
    match result {
        Ok(Ok(SpaceAck::ChatTicket(observation))) => Ok(observation),
        // None of the ordinary Space errors proves this ticket did not append.
        _ => Err(unresolved()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_ticket_binds_distinct_author_to_exact_room_and_durable_grant() {
        let digest = canonical_record_digest("message", "disposable message").map_err(|error| error.error).unwrap();
        let authorization = ChatTicketAuthorization {
            owner: "did:plc:spaceowner",
            grant_owner: "did:plc:browserauthor",
            source: AuthorizationSource::BrowserOwner,
            issuer: "https://pds.example.invalid",
            resource: "https://pds.example.invalid",
            client: "fixture-client",
            grant: "durable-grant",
            generation: [1; 32],
            author: "did:plc:browserauthor",
            space: "at:space/did:plc:spaceowner/com.example.mcpchat/spacekey",
            room_id: "configuredroom",
            message_id: "message",
            record_digest: digest,
        };
        let ticket = ChatTicketIdentity {
            id: "a".repeat(32),
            owner: authorization.owner.into(),
            grant_owner: authorization.grant_owner.into(),
            source: authorization.source,
            issuer: authorization.issuer.into(),
            resource: authorization.resource.into(),
            client: authorization.client.into(),
            grant: authorization.grant.into(),
            generation: authorization.generation,
            author: authorization.author.into(),
            space: authorization.space.into(),
            room_id: authorization.room_id.into(),
            message_id: authorization.message_id.into(),
            record_digest: authorization.record_digest,
        };
        assert!(AdmittedChatTicket::from_acknowledged_admission(ticket.clone(), &authorization).is_ok());

        for wrong in [
            ChatTicketAuthorization { author: "did:plc:outsider", grant_owner: "did:plc:outsider", ..authorization },
            ChatTicketAuthorization { room_id: "anotherroom", ..authorization },
            ChatTicketAuthorization { space: "at:space/did:plc:spaceowner/com.example.mcpchat/other", ..authorization },
            ChatTicketAuthorization { message_id: "anothermessage", ..authorization },
            ChatTicketAuthorization { grant: "different-grant", ..authorization },
            ChatTicketAuthorization { generation: [2; 32], ..authorization },
        ] {
            assert!(AdmittedChatTicket::from_acknowledged_admission(ticket.clone(), &wrong).is_err());
        }
        let mut wrong_principal = ticket.clone();
        wrong_principal.grant_owner = authorization.owner.into();
        assert!(wrong_principal.target().is_err());

        // A retained fence survives rotation and can only settle the
        // original ticket. An attempt to relabel it cannot reuse the row.
        let fence = ChatTicketOutcome::Fenced.mutation(&ticket);
        let raw = fence.val.unwrap();
        let mut rotated = ticket.clone();
        rotated.generation = [2; 32];
        assert_eq!(rotated.key(), ticket.key());
        assert_eq!(ChatTicketOutcome::decode(&raw, &rotated), None);
        assert_eq!(ChatTicketOutcome::decode(&raw, &ticket), Some(ChatTicketOutcome::Fenced));
    }
}

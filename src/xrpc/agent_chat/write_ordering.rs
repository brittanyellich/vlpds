//! Owner-side journal for Chat writes. The native author worker is responsible
//! for terminal evidence. This journal only orders admissions and closure.
use super::author_ticket::{
    append_guarded_chat, fence_guarded_chat, AdmittedChatTicket, ChatTicketAuthorization, ChatTicketIdentity,
    ChatTicketOutcome,
};
use crate::xrpc::{
    cas::{Cond, Op},
    App, XResult, XrpcError,
};
use bytes::Bytes;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

// Bound the size of the owner CAS row and the work required to close a grant.
const MAX_PENDING_TICKETS: usize = 32;
const BROWSER_JOURNAL_PREFIX: &str = "group-chat:browser-write-order:v1:";
const BROWSER_ADMISSION_EPOCH: &str = "group-chat:browser-admission-epoch:v1";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
enum Phase {
    Open,
    Closing,
    Revoked,
}

#[derive(Deserialize, Serialize)]
struct State<T> {
    phase: Phase,
    pending: BTreeMap<String, T>,
}

impl<T> Default for State<T> {
    fn default() -> Self {
        Self { phase: Phase::Open, pending: BTreeMap::new() }
    }
}

pub(crate) struct OwnerJournal<'a> {
    app: &'a App,
    owner: &'a str,
    authorization_key: &'a str,
    authorization_bytes: &'a Bytes,
    generation: [u8; 32],
    journal_key: String,
}

impl<'a> OwnerJournal<'a> {
    /// The authorization row comes from the trusted browser or MCP admission
    /// path. Its bytes, not a second observational read, guard ticket insertion.
    pub(crate) fn new(app: &'a App, owner: &'a str, authorization_key: &'a str, generation: &'a Bytes) -> Self {
        let mut digest = Sha256::new();
        digest.update((authorization_key.len() as u64).to_be_bytes());
        digest.update(authorization_key);
        digest.update(generation);
        let journal_key = format!("group-chat:write-order:v1:{}", hex::encode(digest.finalize()));
        Self {
            app,
            owner,
            authorization_key,
            authorization_bytes: generation,
            generation: Sha256::digest(generation).into(),
            journal_key,
        }
    }

    pub(super) fn browser(app: &'a App, author: &'a str, session_key: &'a str, session: &'a Bytes) -> Self {
        Self {
            app,
            owner: author,
            authorization_key: session_key,
            authorization_bytes: session,
            generation: Sha256::digest(session_key).into(),
            journal_key: Self::browser_journal_key(session_key),
        }
    }

    pub(crate) fn browser_journal_key(session_key: &str) -> String {
        format!("{BROWSER_JOURNAL_PREFIX}{}", hex::encode(Sha256::digest(session_key)))
    }

    /// Close the journal identified by the immutable OAuth session key.
    /// If it does not yet exist, delete the session only if no send admits
    /// a ticket before the delete commits.
    pub(crate) async fn closed_browser_guard(
        app: &App,
        author: &str,
        session_key: &str,
        session: &Bytes,
    ) -> XResult<Cond> {
        let journal = OwnerJournal::browser(app, author, session_key, session);
        if app.get_private(author, &journal.journal_key).await?.is_none() {
            return Ok(Cond::eq(journal.journal_key, None));
        }
        journal.drain_chat().await?;
        let (raw, state) = journal.load::<ChatTicketIdentity>().await?;
        if state.phase == Phase::Open || !state.pending.is_empty() {
            return Err(retry());
        }
        Ok(Cond::eq(journal.journal_key, raw))
    }

    pub(crate) async fn delete_browser_session(app: &App, author: &str, session_key: &str) -> XResult<()> {
        let journal_key = Self::browser_journal_key(session_key);
        if app.private_cas(author, vec![Cond::eq(&journal_key, None)], vec![Op::put(session_key, None)]).await?.applied
        {
            return Ok(());
        }
        let current = app.get_private(author, session_key).await?.unwrap_or_default();
        let journal = OwnerJournal::browser(app, author, session_key, &current);
        journal.drain_chat().await?;
        app.private_cas(author, vec![], vec![Op::put(session_key, None)]).await?;
        Ok(())
    }

    /// Drain browser journals before account-wide OAuth revocation. An
    /// admission during the scan invalidates the final delete and is drained
    /// on retry. OAuth sessions with no journal need no writer operation.
    pub(crate) async fn revoke_all_browser_sessions(app: &App, author: &str, writes: Vec<Op>) -> XResult<usize> {
        for _ in 0..8 {
            let epoch = app.get_private(author, BROWSER_ADMISSION_EPOCH).await?;
            let journals = crate::xrpc::internal::scan_private_anywhere(app, author, BROWSER_JOURNAL_PREFIX).await?;
            for (journal_key, _) in journals {
                let unused = Bytes::new();
                let journal = OwnerJournal {
                    app,
                    owner: author,
                    authorization_key: "",
                    authorization_bytes: &unused,
                    generation: [0; 32],
                    journal_key,
                };
                journal.drain_chat().await?;
            }
            let result =
                app.private_cas(author, vec![Cond::eq(BROWSER_ADMISSION_EPOCH, epoch)], writes.clone()).await?;
            if result.applied {
                return Ok(result.deleted.len());
            }
        }
        Err(retry())
    }

    pub(crate) async fn close_browser_enrollment(app: &App, author: &str, session_key: &str) -> XResult<()> {
        let unused = Bytes::new();
        OwnerJournal::browser(app, author, session_key, &unused).drain_chat().await
    }

    pub(super) fn generation(&self) -> [u8; 32] {
        self.generation
    }

    pub(super) async fn send(
        &self,
        authorization: &ChatTicketAuthorization<'_>,
        text: &str,
    ) -> XResult<ChatTicketOutcome> {
        let key = serde_json::to_vec(&(
            &self.journal_key,
            authorization.author,
            authorization.space,
            authorization.room_id,
            authorization.message_id,
            authorization.record_digest,
        ))
        .map_err(XrpcError::from_err)?;
        let digest = Sha256::digest(key);
        let identity = ChatTicketIdentity {
            id: hex::encode(&digest[..16]),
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
        let ticket = self.admit_chat(identity.clone(), authorization).await?;
        crate::xrpc::cas::pause_point("chat_write_after_admission", self.owner).await;
        let outcome = append_guarded_chat(self.app, &ticket, text).await?;
        self.settle(&identity.id, &identity).await?;
        Ok(outcome)
    }

    pub(crate) async fn admit_chat(
        &self,
        identity: ChatTicketIdentity,
        authorization: &ChatTicketAuthorization<'_>,
    ) -> XResult<AdmittedChatTicket> {
        if authorization.grant_owner != self.owner || authorization.generation != self.generation {
            return Err(XrpcError::auth("Chat ticket does not match owner authorization"));
        }
        identity.validate_authorization(authorization)?;
        self.admit(&identity.id, &identity).await?;
        AdmittedChatTicket::from_acknowledged_admission(identity, authorization)
    }

    pub(crate) async fn drain_chat(&self) -> XResult<()> {
        for (id, identity) in self.close::<ChatTicketIdentity>().await? {
            fence_guarded_chat(self.app, &identity).await?;
            self.settle(&id, &identity).await?;
        }
        Ok(())
    }

    pub(crate) async fn revoke_chat(&self, tombstone: &Bytes) -> XResult<()> {
        self.drain_chat().await?;
        if self.finish::<ChatTicketIdentity>(tombstone).await? {
            Ok(())
        } else {
            Err(retry())
        }
    }

    async fn load<T: DeserializeOwned>(&self) -> XResult<(Option<Bytes>, State<T>)> {
        let prior = self.app.get_private(self.owner, &self.journal_key).await?;
        let state = prior.as_deref().map(serde_json::from_slice).transpose().map_err(XrpcError::from_err)?;
        Ok((prior, state.unwrap_or_default()))
    }

    async fn store<T: Serialize>(
        &self,
        prior: Option<Bytes>,
        state: &State<T>,
        require_current_authority: bool,
        revoke: Option<Bytes>,
    ) -> XResult<bool> {
        let mut conditions = vec![Cond::eq(&self.journal_key, prior)];
        if require_current_authority {
            conditions.push(Cond::eq(self.authorization_key, Some(self.authorization_bytes.clone())));
        }
        let encoded = serde_json::to_vec(state).map(Bytes::from).map_err(XrpcError::from_err)?;
        let mut writes = vec![Op::put(&self.journal_key, Some(encoded))];
        if require_current_authority && revoke.is_none() && self.journal_key.starts_with(BROWSER_JOURNAL_PREFIX) {
            let epoch = self.app.get_private(self.owner, BROWSER_ADMISSION_EPOCH).await?;
            conditions.push(Cond::eq(BROWSER_ADMISSION_EPOCH, epoch));
            let next = Bytes::from(crate::space::token::new_jti());
            writes.push(Op::put(BROWSER_ADMISSION_EPOCH, Some(next)));
        }
        if let Some(bytes) = revoke {
            writes.push(Op::put(self.authorization_key, Some(bytes)));
        }
        Ok(self.app.private_cas(self.owner, conditions, writes).await?.applied)
    }

    async fn admit<T>(&self, id: &str, ticket: &T) -> XResult<()>
    where
        T: Clone + DeserializeOwned + Eq + Serialize,
    {
        for _ in 0..8 {
            let (prior, mut state) = self.load::<T>().await?;
            if state.phase != Phase::Open {
                return Err(XrpcError::auth("Chat grant is closing or revoked"));
            }
            match state.pending.get(id) {
                Some(previous) if previous != ticket => {
                    return Err(XrpcError::auth("Chat ticket identity does not match"));
                }
                None if state.pending.len() >= MAX_PENDING_TICKETS => {
                    return Err(XrpcError::unavailable(
                        "ChatWriteAdmissionFull",
                        "This grant has pending sends. Retry the same operation.",
                    ));
                }
                _ => {}
            }
            state.pending.insert(id.to_owned(), ticket.clone());
            if self.store(prior, &state, true, None).await? {
                return Ok(());
            }
        }
        Err(retry())
    }

    /// Returns the durable pending set. Closing is idempotent across retries
    /// and prevents the owner from admitting further work for this generation.
    async fn close<T>(&self) -> XResult<BTreeMap<String, T>>
    where
        T: DeserializeOwned + Serialize,
    {
        for _ in 0..8 {
            let (prior, mut state) = self.load::<T>().await?;
            if state.phase != Phase::Open {
                return Ok(state.pending);
            }
            state.phase = Phase::Closing;
            if self.store(prior, &state, false, None).await? {
                return Ok(state.pending);
            }
        }
        Err(retry())
    }

    /// Called only with a terminal outcome fetched from the author worker
    /// for this exact ticket. Unavailable or absent outcomes never call this.
    async fn settle<T>(&self, id: &str, exact: &T) -> XResult<()>
    where
        T: DeserializeOwned + Eq + Serialize,
    {
        for _ in 0..8 {
            let (prior, mut state) = self.load::<T>().await?;
            match state.pending.get(id) {
                None => return Ok(()),
                Some(previous) if previous != exact => {
                    return Err(XrpcError::auth("Chat ticket identity does not match"));
                }
                Some(_) => {}
            }
            state.pending.remove(id);
            if self.store(prior, &state, false, None).await? {
                return Ok(());
            }
        }
        Err(retry())
    }

    /// Commit the exact authorization tombstone and the terminal journal
    /// phase together. A missing writer acknowledgement leaves closure pending.
    async fn finish<T>(&self, tombstone: &Bytes) -> XResult<bool>
    where
        T: DeserializeOwned + Serialize,
    {
        for _ in 0..8 {
            let (prior, mut state) = self.load::<T>().await?;
            if state.phase == Phase::Revoked {
                return Ok(true);
            }
            if state.phase != Phase::Closing || !state.pending.is_empty() {
                return Ok(false);
            }
            state.phase = Phase::Revoked;
            if self.store(prior, &state, true, Some(tombstone.clone())).await? {
                return Ok(true);
            }
        }
        Err(retry())
    }
}

fn retry() -> XrpcError {
    XrpcError::unavailable("ChatWriteOrderingBusy", "Chat write ordering is busy. Retry the same operation.")
}

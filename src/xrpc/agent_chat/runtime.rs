//! Preview chat over the local PDS Spaces XRPCs.

use super::{
    author_ticket::{canonical_record_digest, AuthorizationSource, ChatTicketAuthorization, ChatTicketOutcome},
    credentials::{self, MESSAGE, THREAD},
    oauth_client::LoopbackOAuth,
    write_ordering::OwnerJournal,
    ChatSession, ScopedSession, SessionScope, ToolResult,
};
use crate::xrpc::{agent_dispatch::Binding, App};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use p256::{
    ecdsa::{signature::Signer, Signature, SigningKey},
    elliptic_curve::Generate,
};
use reqwest::{Method, Response};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as J};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use vlatproto::tid::Tid;
use zeroize::Zeroizing;

pub struct Session {
    scope: SessionScope,
    oauth: LoopbackOAuth,
    key: SigningKey,
    access: Zeroizing<String>,
    holder: SigningKey,
    grant: super::rotation::Grant,
    agent_authored: bool,
    shared_repos: Option<Vec<String>>,
    room_title: Option<String>,
    oplog_retention: Option<std::time::Duration>,
}

impl ScopedSession for Session {
    fn binding(&self) -> &Binding {
        self.scope.binding()
    }

    async fn send_admitted(
        &self,
        app: &App,
        admission: &crate::xrpc::agent_dispatch_auth::Admission,
        message_id: &str,
        text: &str,
    ) -> ToolResult {
        let client = admission.client().ok_or("conversation_unavailable")?;
        self.active_thread().await?;
        self.check_ordered_write(app).await?;
        if !admission.is_current(app).await {
            return Err("conversation_unavailable");
        }
        let grant = admission.grant();
        let row = grant.row().map_err(|_| "conversation_unavailable")?;
        let journal = OwnerJournal::new(app, grant.owner, &row, &admission.generation);
        self.send_ordered(
            &journal,
            ChatTicketAuthorization {
                owner: grant.owner,
                grant_owner: grant.owner,
                source: AuthorizationSource::Mcp,
                issuer: grant.issuer,
                resource: grant.resource,
                client,
                grant: grant.id,
                generation: journal.generation(),
                author: self.author(),
                space: &self.binding().space,
                room_id: self.conversation(),
                message_id,
                record_digest: canonical_record_digest(message_id, text).map_err(|_| "invalid_arguments")?,
            },
            text,
        )
        .await
    }
}

impl Session {
    /// The room gateway checks the human session, exact room and membership
    /// before opening the scoped OAuth session for this author.
    pub(super) async fn open_browser(app: &App, scope: SessionScope, oauth: LoopbackOAuth) -> Option<Self> {
        Self::open_for(app, scope, oauth, true).await
    }

    pub async fn open(app: &App, scope: SessionScope, listener: &str) -> Option<Self> {
        let oauth = LoopbackOAuth::with_listener(&app.public_url, listener).ok()?;
        Self::open_with(app, scope, oauth).await
    }

    pub async fn open_with(app: &App, scope: SessionScope, oauth: LoopbackOAuth) -> Option<Self> {
        Self::open_for(app, scope, oauth, false).await
    }

    /// Explicit local preview provider for a signed, admitted agent binding.
    /// A missing or revoked agent grant cannot fall back to the owner grant.
    pub async fn open_agent(app: &App, scope: SessionScope, listener: &str) -> Option<Self> {
        let oauth = LoopbackOAuth::with_listener(&app.public_url, listener).ok()?;
        let binding = scope.binding();
        crate::xrpc::agent_dispatch::verify_binding(app, scope.owner(), binding).await.ok()?;
        let space = crate::xrpc::space::Space::parse(&binding.space).ok()?;
        let row = crate::xrpc::space_policy::live_space(app, &space).await.ok()?;
        if !matches!(row.policy, crate::space::rows::Policy::Member { public_read: false, public_write: false, .. })
            || !crate::xrpc::space_policy::authorize_repo(app, &space, &row, Some(&binding.agent), "write", None)
                .await
                .ok()?
        {
            return None;
        }
        Self::open_for(app, scope, oauth, true).await
    }

    async fn open_for(app: &App, scope: SessionScope, oauth: LoopbackOAuth, agent_authored: bool) -> Option<Self> {
        let author = if agent_authored { &scope.binding().agent } else { scope.owner() };
        let (key, tokens, grant) = credentials::refresh_subject(app, &scope, &oauth, author).await.ok()?;
        Some(Self {
            scope,
            oauth,
            key: SigningKey::from_slice(key.as_slice()).ok()?,
            access: tokens.access,
            holder: SigningKey::generate(),
            grant,
            agent_authored,
            shared_repos: None,
            room_title: None,
            oplog_retention: app.config.space_oplog_retention,
        })
    }

    /// Called only after shared dispatch has verified the roster and caller.
    pub(in crate::xrpc) async fn open_shared(
        app: &App,
        scope: SessionScope,
        oauth: LoopbackOAuth,
        repos: Vec<String>,
        room_title: Option<String>,
    ) -> Option<Self> {
        let mut session = Self::open_for(app, scope, oauth, true).await?;
        session.shared_repos = Some(repos);
        session.room_title = room_title;
        Some(session)
    }

    fn author(&self) -> &str {
        if self.agent_authored {
            &self.binding().agent
        } else {
            self.scope.owner()
        }
    }

    pub(super) async fn credential(&self) -> Option<Zeroizing<String>> {
        let request = self
            .oauth
            .xrpc(Method::GET, "com.atproto.space.getDelegationToken")?
            .query(&[("space", &self.binding().space)]);
        let response = self.oauth.scoped(&self.key, &self.access, request).await?.error_for_status().ok()?;
        let body: J = response.json().await.ok()?;
        let token = body["token"].as_str()?;
        let mut key = vec![0x80, 0x24];
        key.extend_from_slice(self.holder.verifying_key().to_sec1_point(true).as_bytes());
        let response = self.oauth.xrpc(Method::POST, "com.atproto.space.authorizeSpaceSync")?
            .json(&json!({"space": self.binding().space, "credentialKey": format!("did:key:z{}", bs58::encode(key).into_string()), "delegationToken": token}))
            .send().await.ok()?.error_for_status().ok()?;
        let body: J = response.json().await.ok()?;
        Some(Zeroizing::new(body["credential"].as_str()?.to_owned()))
    }

    async fn read(&self, nsid: &str, repo: &str, credential: &str, query: &[(&str, &str)]) -> ToolResult {
        let mut request = self
            .oauth
            .xrpc(Method::GET, nsid)
            .ok_or("storage_error")?
            .query(&[("space", self.binding().space.as_str()), ("repo", repo)])
            .query(query);
        for (name, value) in crate::space::httpsig::headers(credential, repo, |base| {
            let sig: Signature = self.holder.sign(base);
            sig.to_bytes().into()
        }) {
            request = request.header(name, value);
        }
        let profile = match nsid {
            "com.atproto.space.getRecord" => Some(crate::space::mac::Profile::Record),
            "com.atproto.space.listRepoOps" => Some(crate::space::mac::Profile::Commit),
            _ => None,
        };
        let mac = if let Some(profile) = profile {
            let description = self.describe_repo(repo).await.ok_or("storage_error")?;
            let kem = crate::space::mac::kem_key_of(&description["didDoc"]).ok_or("storage_error")?;
            let (share, secret) = crate::space::mac::encapsulate(&kem).map_err(|_| "storage_error")?;
            request =
                request.header(crate::space::mac::ACCEPT_SIGNATURE, crate::space::mac::format_request(profile, &share));
            Some((profile, share, Zeroizing::new(secret)))
        } else {
            None
        };
        let response = request.send().await.map_err(|_| "storage_error")?;
        let status = response.status();
        let headers = mac.as_ref().map(|_| response.headers().clone());
        let body: J = response.json().await.map_err(|_| "storage_error")?;
        if !status.is_success() {
            if nsid == "com.atproto.space.listRepoOps" && body["error"] == "RepoNotFound" {
                return Ok(J::Null);
            }
            return Err("storage_error");
        }
        if let Some(((profile, share, secret), headers)) = mac.zip(headers) {
            let header = |name: &str| {
                let values: Vec<_> = headers.get_all(name).iter().filter_map(|value| value.to_str().ok()).collect();
                (!values.is_empty()).then(|| values.join(", "))
            };
            if matches!(profile, crate::space::mac::Profile::Commit) {
                let commit = crate::space::commit::Commit::from_json(&body["commit"]).ok_or("storage_error")?;
                if commit.repo != repo || commit.space != self.binding().space {
                    return Err("storage_error");
                }
                crate::space::mac::verify_commit(&commit, &share, &secret, &header).map_err(|_| "storage_error")?;
            } else {
                let uri = body["uri"].as_str().ok_or("storage_error")?;
                let cid = body["cid"].as_str().ok_or("storage_error")?;
                crate::space::mac::verify_record(uri, cid, &share, &secret, &header).map_err(|_| "storage_error")?;
            }
        }
        Ok(body)
    }

    async fn thread(&self, credential: &str) -> ToolResult {
        self.read(
            "com.atproto.space.getRecord",
            self.author(),
            credential,
            &[("collection", THREAD), ("rkey", self.thread_key())],
        )
        .await
        .map(|body| body["value"].clone())
        .map_err(|_| "conversation_unavailable")
    }

    fn thread_key(&self) -> &str {
        if self.shared_repos.is_some() {
            "shared"
        } else {
            "self"
        }
    }

    fn thread_record(&self) -> J {
        if self.shared_repos.is_some() {
            // All agents share the Space's conversation ID. Each writes
            // the same start marker in its own repository.
            json!({"$type": THREAD, "conversation": self.conversation()})
        } else {
            json!({"$type": THREAD, "agent": self.binding().agent})
        }
    }

    async fn active_thread(&self) -> Result<Zeroizing<String>, &'static str> {
        let credential = self.credential().await.ok_or("conversation_unavailable")?;
        let thread = self.thread(&credential).await?;
        let active = if self.shared_repos.is_some() {
            thread == self.thread_record()
        } else {
            thread["agent"] == self.binding().agent
        };
        if !active {
            return Err("conversation_unavailable");
        }
        Ok(credential)
    }

    async fn create(&self, collection: &str, rkey: &str, record: &J) -> Result<Response, &'static str> {
        let request = self
            .oauth
            .xrpc(Method::POST, "com.atproto.space.createRecord")
            .ok_or("storage_error")?
            .json(&json!({"space": self.binding().space, "repo": self.author(), "collection": collection,
                "rkey": rkey, "record": record, "validate": false}));
        self.oauth.scoped(&self.key, &self.access, request).await.ok_or("storage_error")
    }
}

#[derive(Serialize, Deserialize)]
struct HistoryCursor {
    version: u8,
    observed_at: u64,
    context: String,
    revisions: Vec<Option<String>>,
}

impl Session {
    async fn describe_repo(&self, did: &str) -> Option<J> {
        self.oauth
            .xrpc(Method::GET, "com.atproto.repo.describeRepo")?
            .query(&[("repo", did)])
            .send()
            .await
            .ok()?
            .error_for_status()
            .ok()?
            .json()
            .await
            .ok()
    }

    async fn verified_label(&self, did: &str) -> Option<String> {
        let identity = self.describe_repo(did).await?;
        if identity["did"] != did || identity["handleIsCorrect"] != true {
            return None;
        }
        identity["handle"].as_str().filter(|handle| *handle != "handle.invalid").map(str::to_owned)
    }

    async fn history_records(&self, repo: &str, credential: &str) -> Result<Vec<J>, &'static str> {
        let mut messages = Vec::new();
        let mut cursor = None::<String>;
        loop {
            let mut query = vec![("collection", MESSAGE), ("limit", "50")];
            if let Some(cursor) = &cursor {
                query.push(("cursor", cursor));
            }
            let body = self.read("com.atproto.space.listRecords", repo, credential, &query).await?;
            for record in body["records"].as_array().ok_or("storage_error")? {
                messages.push(json!({"authorDid": repo, "messageId": record["rkey"], "cid": record["cid"],
                    "text": record["value"]["text"]}));
            }
            let Some(next) = body["cursor"].as_str() else { break };
            if cursor.as_deref() == Some(next) {
                return Err("storage_error");
            }
            cursor = Some(next.to_owned());
        }
        Ok(messages)
    }

    async fn history_ops(
        &self,
        repo: &str,
        credential: &str,
        since: Option<&str>,
    ) -> Result<(Option<String>, Vec<J>), &'static str> {
        let mut cursor = None::<String>;
        let mut revision = None;
        let mut messages = Vec::new();
        loop {
            let mut query = vec![("limit", "100")];
            if let Some(since) = since {
                query.push(("since", since));
            }
            if let Some(cursor) = &cursor {
                query.push(("cursor", cursor));
            }
            let body = self.read("com.atproto.space.listRepoOps", repo, credential, &query).await?;
            if body.is_null() && cursor.is_none() && since.is_none() {
                break;
            }
            let head = body["commit"]["rev"].as_str().filter(|rev| Tid::parse(rev).is_some()).ok_or("storage_error")?;
            // Hold the first page's high-water mark. Later concurrent writes
            // remain eligible for the next call even if they appear in a later page.
            let ceiling = revision.get_or_insert_with(|| head.to_owned());
            for op in body["ops"].as_array().ok_or("storage_error")? {
                let rev = op["rev"].as_str().ok_or("storage_error")?;
                if rev > ceiling.as_str() {
                    break;
                }
                if op["collection"] == MESSAGE && op["cid"].is_string() && op["value"]["text"].is_string() {
                    let stamp = Tid::parse(rev)
                        .and_then(|tid| i64::try_from(tid.micros()).ok())
                        .and_then(chrono::DateTime::from_timestamp_micros);
                    let mut message = json!({"authorDid": repo, "messageId": op["rkey"], "cid": op["cid"],
                        "text": op["value"]["text"]});
                    if let Some(stamp) = stamp {
                        message["committedAt"] = stamp.to_rfc3339_opts(chrono::SecondsFormat::Micros, true).into();
                    }
                    messages.push(message);
                }
            }
            let Some(next) = body["cursor"].as_str() else { break };
            if cursor.as_deref().is_some_and(|previous| previous == next) {
                return Err("storage_error");
            }
            if next.split_once('/').is_some_and(|(rev, _)| rev > ceiling.as_str()) {
                break;
            }
            cursor = Some(next.to_owned());
        }
        Ok((revision, messages))
    }

    pub(super) async fn send_browser_ordered(
        &self,
        app: &App,
        room_id: &str,
        message_id: &str,
        text: &str,
    ) -> ToolResult {
        use crate::oauth::store;
        self.check_ordered_write(app).await?;
        let author = self.author();
        let key = store::session_key(&self.grant.id);
        let (session, raw) = store::get_session_raw(app, author, &self.grant.id)
            .await
            .map_err(|_| "conversation_unavailable")?
            .ok_or("conversation_unavailable")?;
        if session.did != author || session.id != self.grant.id || session.client_id != self.grant.client {
            return Err("conversation_unavailable");
        }
        let journal = OwnerJournal::browser(app, author, &key, &raw);
        self.send_ordered(
            &journal,
            ChatTicketAuthorization {
                owner: self.scope.owner(),
                grant_owner: author,
                source: AuthorizationSource::BrowserOwner,
                issuer: &self.grant.issuer,
                resource: &self.grant.issuer,
                client: &self.grant.client,
                grant: &self.grant.id,
                generation: journal.generation(),
                author,
                space: &self.binding().space,
                room_id,
                message_id,
                record_digest: canonical_record_digest(message_id, text).map_err(|_| "invalid_arguments")?,
            },
            text,
        )
        .await
    }

    async fn check_ordered_write(&self, app: &App) -> Result<(), &'static str> {
        use crate::xrpc::{space, space_policy};
        let denied = |_| "conversation_unavailable";
        let target = space::Space::parse(&self.binding().space).map_err(denied)?;
        let policy = space_policy::live_space(app, &target).await.map_err(denied)?;
        if space::space_takendown(app, &target).await.map_err(denied)?
            || !space_policy::authorize_repo(app, &target, &policy, Some(self.author()), "write", None)
                .await
                .map_err(denied)?
        {
            return Err("conversation_unavailable");
        }
        crate::ratelimit::check_space_write(Some(self.author()), crate::ratelimit::CREATE_POINTS).map_err(denied)
    }

    async fn send_ordered(
        &self,
        journal: &OwnerJournal<'_>,
        authorization: ChatTicketAuthorization<'_>,
        text: &str,
    ) -> ToolResult {
        match journal.send(&authorization, text).await.map_err(|_| "storage_error")? {
            ChatTicketOutcome::Appended { cid, .. } | ChatTicketOutcome::Existing { cid } => Ok(json!({
                "messageId": authorization.message_id, "authorDid": authorization.author, "cid": cid.to_string(),
            })),
            ChatTicketOutcome::Conflict => Err("idempotency_conflict"),
            ChatTicketOutcome::Fenced => Err("conversation_unavailable"),
        }
    }

    pub(super) async fn send_record(&self, message_id: &str, text: &str, credential: &str) -> ToolResult {
        let record = json!({"$type": MESSAGE, "text": text});
        let response = self.create(MESSAGE, message_id, &record).await?;
        let status = response.status();
        let body: J = response.json().await.map_err(|_| "storage_error")?;
        let stored = if status.is_success() {
            body
        } else if body["error"] == "RecordAlreadyExists" {
            let existing = self
                .read(
                    "com.atproto.space.getRecord",
                    self.author(),
                    credential,
                    &[("collection", MESSAGE), ("rkey", message_id)],
                )
                .await?;
            if existing["value"] != record {
                return Err("idempotency_conflict");
            }
            existing
        } else {
            return Err("storage_error");
        };
        let cid = stored["cid"].as_str().ok_or("storage_error")?;
        Ok(json!({"messageId": message_id, "authorDid": self.author(), "cid": cid}))
    }

    async fn read_history_page(
        &self,
        credential: &str,
        repo: &str,
        cursor: Option<&str>,
        limit: &str,
        messages: &mut Vec<J>,
    ) -> Result<Option<String>, &'static str> {
        let mut query = vec![("collection", MESSAGE), ("limit", limit)];
        if let Some(cursor) = cursor {
            query.push(("cursor", cursor));
        }
        let body = self.read("com.atproto.space.listRecords", repo, credential, &query).await?;
        for record in body["records"].as_array().ok_or("storage_error")? {
            messages.push(json!({"authorDid": repo, "messageId": record["rkey"], "cid": record["cid"],
                "text": record["value"]["text"]}));
        }
        let next = body["cursor"].as_str();
        if next.is_some() && next == cursor {
            return Err("storage_error");
        }
        Ok(next.map(str::to_owned))
    }

    pub(super) async fn history_page(&self, credential: &str, repos: &[&str], cursor: Option<&str>) -> ToolResult {
        let positions: BTreeMap<String, String> = match cursor.filter(|cursor| !cursor.is_empty()) {
            Some(cursor) if cursor.len() <= 32768 => {
                let bytes = URL_SAFE_NO_PAD.decode(cursor).map_err(|_| "invalid_history_cursor")?;
                let (space, positions): (String, BTreeMap<String, String>) =
                    serde_json::from_slice(&bytes).map_err(|_| "invalid_history_cursor")?;
                if space != self.binding().space {
                    return Err("invalid_history_cursor");
                }
                positions
            }
            Some(_) => return Err("invalid_history_cursor"),
            None => BTreeMap::new(),
        };
        let continuing = cursor.is_some_and(|cursor| !cursor.is_empty());
        let mut messages = Vec::new();
        let mut next = BTreeMap::new();
        for &repo in repos {
            let position = positions.get(repo).map(String::as_str);
            if continuing && position.is_none() {
                continue;
            }
            if let Some(position) = self.read_history_page(credential, repo, position, "16", &mut messages).await? {
                next.insert(repo, position);
            }
        }
        let mut page = json!({"conversationId": self.conversation(), "messages": messages});
        if !next.is_empty() {
            let bytes = serde_json::to_vec(&(&self.binding().space, next)).map_err(|_| "storage_error")?;
            page["nextCursor"] = json!(URL_SAFE_NO_PAD.encode(bytes));
        }
        Ok(page)
    }

    pub(super) async fn incremental_history(
        &self,
        credential: &str,
        repos: BTreeSet<&String>,
        cursor: &str,
    ) -> ToolResult {
        let now = vlatproto::tid::now_micros();
        let context = serde_json::to_vec(&(self.binding().space.as_str(), &repos)).map_err(|_| "storage_error")?;
        let baseline = HistoryCursor {
            version: 1,
            observed_at: now,
            context: hex::encode(Sha256::digest(context)),
            revisions: vec![None; repos.len()],
        };
        let mut checkpoint = if cursor.is_empty() {
            baseline
        } else {
            let decoded = URL_SAFE_NO_PAD.decode(cursor).map_err(|_| "invalid_history_cursor")?;
            let parsed: HistoryCursor = serde_json::from_slice(&decoded).map_err(|_| "invalid_history_cursor")?;
            if parsed.version != 1
                || parsed.observed_at > now
                || parsed.context != baseline.context
                || parsed.revisions.len() != repos.len()
                || parsed.revisions.iter().flatten().any(|rev| Tid::parse(rev).is_none())
            {
                return Err("invalid_history_cursor");
            }
            if self
                .oplog_retention
                .is_some_and(|window| u128::from(now.saturating_sub(parsed.observed_at)) >= window.as_micros())
            {
                return Err("history_cursor_expired");
            }
            parsed
        };
        let mut advanced = false;
        let mut messages = Vec::new();
        for (repo, since) in repos.into_iter().zip(&mut checkpoint.revisions) {
            // An initial read includes records that predate retained commit
            // metadata, with no timestamp inferred from their client-chosen IDs.
            let baseline_records =
                if cursor.is_empty() { self.history_records(repo, credential).await? } else { Vec::new() };
            let (revision, mut batch) = self.history_ops(repo, credential, since.as_deref()).await?;
            let known: BTreeSet<_> = batch.iter().filter_map(|message| message["messageId"].as_str()).collect();
            let unknown = baseline_records
                .into_iter()
                .filter(|message| message["messageId"].as_str().is_some_and(|id| !known.contains(id)))
                .collect::<Vec<_>>();
            batch.extend(unknown);
            if since.as_ref().zip(revision.as_ref()).is_some_and(|(since, rev)| since > rev) {
                return Err("invalid_history_cursor");
            }
            advanced |= *since != revision;
            *since = revision;
            if !batch.is_empty() {
                if let Some(handle) = self.verified_label(repo).await {
                    for message in &mut batch {
                        message["authorHandle"] = handle.clone().into();
                    }
                }
            }
            messages.extend(batch);
        }
        let key = |message: &J| {
            ["committedAt", "authorDid", "messageId"].map(|field| message[field].as_str().unwrap_or("").to_owned())
        };
        messages.sort_by_cached_key(key);
        if advanced {
            checkpoint.observed_at = now;
        }
        let encoded = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&checkpoint).map_err(|_| "storage_error")?);
        let history_status = match (cursor.is_empty(), messages.is_empty()) {
            (true, true) => "empty_room",
            (false, true) => "caught_up",
            (_, false) => "messages",
        };
        Ok(json!({
            "conversationId": self.conversation(),
            "messages": messages,
            "historyStatus": history_status,
            "resumeCursor": encoded,
            "nextCursor": encoded,
        }))
    }

    pub(super) async fn history_with_credential(&self, credential: &str, repos: &[&str]) -> ToolResult {
        let mut messages = Vec::new();
        for repo in repos {
            messages.extend(self.history_records(repo, credential).await?);
        }
        Ok(json!({"conversationId": self.conversation(), "messages": messages}))
    }
}

impl ChatSession for Session {
    fn conversation(&self) -> &str {
        self.scope.conversation()
    }

    async fn start(&self) -> ToolResult {
        if self.agent_authored {
            self.credential().await.ok_or("conversation_unavailable")?;
        }
        let record = self.thread_record();
        let response = self.create(THREAD, self.thread_key(), &record).await?;
        if !response.status().is_success() {
            let body: J = response.json().await.map_err(|_| "storage_error")?;
            if body["error"] != "RecordAlreadyExists" {
                return Err("storage_error");
            }
            let credential = self.credential().await.ok_or("conversation_unavailable")?;
            if self.thread(&credential).await? != record {
                return Err("conversation_unavailable");
            }
        }
        let mut conversation = json!({"conversationId": self.conversation()});
        if let Some(title) = &self.room_title {
            conversation["title"] = json!(title);
            conversation["space"] = json!(self.binding().space);
            conversation["authorDid"] = json!(self.author());
            if let Some(handle) = self.verified_label(self.author()).await {
                conversation["authorHandle"] = json!(handle);
            }
        }
        Ok(conversation)
    }

    async fn send(&self, message_id: &str, text: &str) -> ToolResult {
        let credential = self.active_thread().await?;
        self.send_record(message_id, text, &credential).await
    }

    async fn history_page(&self, cursor: &str) -> ToolResult {
        let credential = self.active_thread().await?;
        let legacy = [self.scope.owner(), self.binding().agent.as_str()];
        let shared: Vec<_> = self.shared_repos.iter().flatten().map(String::as_str).collect();
        let repos = if self.shared_repos.is_some() { shared.as_slice() } else { &legacy };
        Session::history_page(self, &credential, repos, Some(cursor)).await
    }

    async fn history(&self) -> ToolResult {
        let credential = self.active_thread().await?;
        let legacy = [self.scope.owner(), self.binding().agent.as_str()];
        let shared: Vec<_> = self.shared_repos.iter().flatten().map(String::as_str).collect();
        let repos = if self.shared_repos.is_some() { shared.as_slice() } else { &legacy };
        self.history_with_credential(&credential, repos).await
    }

    async fn history_since(&self, cursor: &str) -> ToolResult {
        let legacy = [self.scope.owner().to_owned(), self.binding().agent.clone()];
        let repos: BTreeSet<_> = self.shared_repos.as_deref().unwrap_or(&legacy).iter().collect();
        let credential = self.active_thread().await?;
        self.incremental_history(&credential, repos, cursor).await
    }
}

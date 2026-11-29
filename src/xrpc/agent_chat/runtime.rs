//! Preview chat over the local PDS Spaces XRPCs.

use super::{
    credentials::{self, MESSAGE, THREAD},
    oauth_client::LoopbackOAuth,
    ChatSession, ScopedSession, SessionScope, ToolResult,
};
use crate::xrpc::{agent_dispatch::Binding, App};
use p256::{
    ecdsa::{signature::Signer, Signature, SigningKey},
    elliptic_curve::Generate,
};
use reqwest::{Method, Response};
use serde_json::{json, Value as J};
use zeroize::Zeroizing;

pub struct Session {
    scope: SessionScope,
    oauth: LoopbackOAuth,
    key: SigningKey,
    access: Zeroizing<String>,
    holder: SigningKey,
    agent_authored: bool,
    shared_repos: Option<Vec<String>>,
}

impl ScopedSession for Session {
    fn binding(&self) -> &Binding {
        self.scope.binding()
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
        let (key, tokens) = credentials::refresh_subject(app, &scope, &oauth, author).await.ok()?;
        Some(Self {
            scope,
            oauth,
            key: SigningKey::from_slice(key.as_slice()).ok()?,
            access: tokens.access,
            holder: SigningKey::generate(),
            agent_authored,
            shared_repos: None,
        })
    }

    /// Called only after shared dispatch has verified the roster and caller.
    pub(in crate::xrpc) async fn open_shared(
        app: &App,
        scope: SessionScope,
        oauth: LoopbackOAuth,
        repos: Vec<String>,
    ) -> Option<Self> {
        let mut session = Self::open_for(app, scope, oauth, true).await?;
        session.shared_repos = Some(repos);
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
        let mac = if nsid == "com.atproto.space.getRecord" {
            let description: J = self
                .oauth
                .xrpc(Method::GET, "com.atproto.repo.describeRepo")
                .ok_or("storage_error")?
                .query(&[("repo", repo)])
                .send()
                .await
                .map_err(|_| "storage_error")?
                .error_for_status()
                .map_err(|_| "storage_error")?
                .json()
                .await
                .map_err(|_| "storage_error")?;
            let kem = crate::space::mac::kem_key_of(&description["didDoc"]).ok_or("storage_error")?;
            let (share, secret) = crate::space::mac::encapsulate(&kem).map_err(|_| "storage_error")?;
            request = request.header(
                crate::space::mac::ACCEPT_SIGNATURE,
                crate::space::mac::format_request(crate::space::mac::Profile::Record, &share),
            );
            Some((share, Zeroizing::new(secret)))
        } else {
            None
        };
        let response =
            request.send().await.map_err(|_| "storage_error")?.error_for_status().map_err(|_| "storage_error")?;
        let headers = mac.as_ref().map(|_| response.headers().clone());
        let body: J = response.json().await.map_err(|_| "storage_error")?;
        if let Some(((share, secret), headers)) = mac.zip(headers) {
            let header = |name: &str| {
                let values: Vec<_> = headers.get_all(name).iter().filter_map(|value| value.to_str().ok()).collect();
                (!values.is_empty()).then(|| values.join(", "))
            };
            let uri = body["uri"].as_str().ok_or("storage_error")?;
            let cid = body["cid"].as_str().ok_or("storage_error")?;
            crate::space::mac::verify_record(uri, cid, &share, &secret, &header).map_err(|_| "storage_error")?;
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

impl Session {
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

    pub(super) async fn history_with_credential(&self, credential: &str, repos: &[&str]) -> ToolResult {
        let mut messages = Vec::new();
        for repo in repos {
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
        Ok(json!({"conversationId": self.conversation()}))
    }

    async fn send(&self, message_id: &str, text: &str) -> ToolResult {
        let credential = self.active_thread().await?;
        self.send_record(message_id, text, &credential).await
    }

    async fn history(&self) -> ToolResult {
        let credential = self.active_thread().await?;
        let legacy = [self.scope.owner(), self.binding().agent.as_str()];
        let shared: Vec<_> = self.shared_repos.iter().flatten().map(String::as_str).collect();
        let repos = if self.shared_repos.is_some() { shared.as_slice() } else { &legacy };
        self.history_with_credential(&credential, repos).await
    }
}

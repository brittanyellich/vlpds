use super::*;
use crate::spaces_mcp_chat::{auth::MountedCredentials, http::Session, owner_session};
use axum::{response::IntoResponse, Json};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use sha2::{Digest, Sha256};
use std::future::Future;
use std::sync::OnceLock;
use tokio::sync::Notify;
use vlatproto::crypto::Purpose;
use vlpds::xrpc::{
    agent_dispatch::{approve, revoke, Binding, Grant},
    agent_dispatch_auth::{MAX_BODY_BYTES, METHOD},
    agent_dispatch_route::Mount,
    authn::authenticate,
    cas::set_pause_hook,
};

const ISSUER: &str = "https://issuer.example.invalid";
const RESOURCE: &str = "https://issuer.example.invalid/mcp";
const BODY: &[u8] = br#"{"name":"chat.retrieve","arguments":{"threadId":"fixture"}}"#;

pub(super) struct Bridge {
    key: Keypair,
    signer: String,
    audience: String,
    url: String,
    client: reqwest::Client,
    chats: Arc<OnceLock<[Session; 2]>>,
}

impl Bridge {
    pub(super) async fn prepare(plc: &MockPlc) -> Self {
        let key = Keypair::generate();
        let operation = vlpds::plc::sign(
            json!({
                "type": "plc_operation",
                "rotationKeys": [key.did_key()],
                "verificationMethods": {"atproto": key.did_key()},
                "alsoKnownAs": ["at://bridge.example.invalid"],
                "services": {},
                "prev": null,
            }),
            &key,
        )
        .unwrap();
        let signer = vlpds::plc::did_for_genesis(&operation).unwrap();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        assert!(client
            .post(format!("{}/{signer}", plc.url))
            .json(&operation)
            .send()
            .await
            .unwrap()
            .status()
            .is_success());

        Self { key, signer, audience: String::new(), url: String::new(), client, chats: Arc::default() }
    }

    pub(super) fn mount(&self) -> Mount {
        let chats = Arc::downgrade(&self.chats);
        Mount::new(&self.signer, ISSUER, RESOURCE, move |binding, body| {
            let chats = chats.clone();
            async move {
                if body.as_ref() == BODY {
                    return Json(binding).into_response();
                }
                let chats = chats.upgrade();
                let Some(session) = chats
                    .as_deref()
                    .and_then(OnceLock::get)
                    .and_then(|sessions| sessions.iter().find(|session| session.binding() == binding))
                else {
                    return axum::http::StatusCode::FORBIDDEN.into_response();
                };
                session.dispatch(&body).await
            }
        })
        .unwrap()
    }

    pub(super) async fn check_scoped_restart(
        &mut self,
        plc: &MockPlc,
        previous: TestServer,
        rotation: Arc<Keypair>,
        store: Arc<object_store::memory::InMemory>,
        alice: &Account,
        bob: &Account,
    ) {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Weak,
        };
        use vlpds::xrpc::agent_chat::{HISTORY, SEND};

        let binding = self.chats.get().unwrap()[1].binding();
        let sealed = Arc::new(MountedCredentials::issue(&previous, bob, binding, "mountedbob").await);
        assert!(vlpds::server::shutdown_gracefully(&previous.app, std::time::Duration::from_secs(5)).await);
        let issuer_url = previous.app.public_url.clone();
        drop(previous);

        let calls = Arc::new(AtomicUsize::new(0));
        let opened = Arc::new(Notify::new());
        let resume = Arc::new(Notify::new());
        let server = Arc::new(OnceLock::<Weak<TestServer>>::new());
        let bob_access = Arc::new(Account { did: bob.did.clone(), handle: bob.handle.clone(), jwt: bob.jwt.clone() });
        let open = {
            let (server, calls, opened, resume) = (server.clone(), calls.clone(), opened.clone(), resume.clone());
            move |scope: vlpds::xrpc::agent_chat::SessionScope| {
                let (server, calls, bob, opened, resume) =
                    (server.clone(), calls.clone(), bob_access.clone(), opened.clone(), resume.clone());
                let sealed = sealed.clone();
                async move {
                    let call = calls.fetch_add(1, Ordering::Relaxed);
                    let server = server.get()?.upgrade()?;
                    if scope.owner() != bob.did {
                        return None;
                    }
                    let session = sealed.open(&server, &bob, scope).await?;
                    if call == 4 {
                        opened.notify_one();
                        resume.notified().await;
                    }
                    Some(session)
                }
            }
        };
        for invalid_origin in [
            "http://issuer.example.invalid",
            "https://issuer.example.invalid/",
            "https://issuer.example.invalid/mcp",
            "https://issuer.example.invalid?preview=1",
            "https://user@issuer.example.invalid",
        ] {
            assert!(Mount::preview_chat(&self.signer, invalid_origin, open.clone()).is_err());
        }
        let mount = Mount::preview_chat(&self.signer, ISSUER, open).unwrap();
        let restarted = Arc::new(
            node_with_public_url(plc, rotation, store, "scoped-chat-restarted", Some(mount), Some(issuer_url)).await,
        );
        assert!(server.set(Arc::downgrade(&restarted)).is_ok());
        self.connect(&restarted).await;

        let alice_args = json!({"conversationId": "mountedalice"});
        assert_eq!(self.chat_call(alice, "chat-alice", HISTORY, alice_args.clone()).await.status(), 401);
        assert_eq!(self.chat_call(alice, "chat-bob", HISTORY, alice_args.clone()).await.status(), 401);
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        let denied = Self::chat_result(self.chat_call(bob, "chat-bob", HISTORY, alice_args).await).await;
        assert_eq!(denied["code"], "conversation_unavailable");
        let message = json!({"conversationId": "mountedbob", "messageId": "restart", "text": "Synthetic restart"});
        let receipt = Self::chat_result(self.chat_call(bob, "chat-bob", SEND, message.clone()).await).await;
        assert_eq!(receipt["authorDid"], bob.did);
        assert_eq!(Self::chat_result(self.chat_call(bob, "chat-bob", SEND, message).await).await, receipt);
        let bob_args = json!({"conversationId": "mountedbob"});
        let history = Self::chat_result(self.chat_call(bob, "chat-bob", HISTORY, bob_args.clone()).await).await;
        let messages = history["messages"].as_array().unwrap();
        assert_eq!(messages.len(), 2);
        assert!(messages.iter().any(|message| message["cid"] == receipt["cid"]));
        assert!(messages
            .iter()
            .any(|message| { message["messageId"] == "beforerestart" && message["authorDid"] == bob.did }));

        let raced = json!({"conversationId": "mountedbob", "messageId": "raced", "text": "Revoked during opening"});
        let (response, ()) = tokio::join!(self.chat_call(bob, "chat-bob", SEND, raced), async {
            tokio::time::timeout(std::time::Duration::from_secs(5), opened.notified()).await.unwrap();
            let credentials = owner_credentials(&restarted, bob).await;
            revoke(&restarted.app, &credentials, grant(bob, "chat-bob"))
                .await
                .unwrap_or_else(|e| panic!("{}", e.message));
            resume.notify_one();
        });
        assert_eq!(response.status(), 401);
        assert_eq!(self.chat_call(bob, "chat-bob", HISTORY, bob_args).await.status(), 401);
        assert_eq!(calls.load(Ordering::Relaxed), 5);
    }

    async fn chat_call(&self, owner: &Account, id: &str, name: &str, args: J) -> reqwest::Response {
        let body = serde_json::to_vec(&json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": name, "arguments": args},
        }))
        .unwrap();
        let mut claims = self.claims(owner, id);
        claims["body_sha256"] = json!(hex::encode(Sha256::digest(&body)));
        let token = Self::sign(&self.key, &claims);
        self.send(&token, &body).await
    }

    async fn chat_result(response: reqwest::Response) -> J {
        assert_eq!(response.headers()["cache-control"], "no-store");
        response.error_for_status().unwrap().json::<J>().await.unwrap()["result"]["structuredContent"].clone()
    }

    pub(super) async fn check_agent_authorship(
        &self,
        s: &TestServer,
        srv: &oauth::Srv,
        owner: &Account,
        agent: &Account,
    ) {
        use tower::ServiceExt;
        use vlpds::xrpc::agent_chat::{credentials, runtime, SessionScope, HISTORY, SEND, START};

        let binding = owner_session(s, owner, agent, "agentauthored").await.binding();
        let scope = credentials::requested_scope(&binding).unwrap();
        let key = oauth::DpopKey::new();
        let flow = oauth::Flow::loopback(&scope, &key);
        let owner_grant = oauth::grant(srv, &mut oauth::Browser::default(), &flow, owner).await;
        let enroll = async |tokens: &oauth::Tokens| {
            credentials::enroll_agent(
                &s.app,
                &owner.did,
                &binding,
                &flow.client_id,
                &key.private_bytes(),
                tokens.refresh.as_deref().unwrap(),
            )
            .await
        };
        assert!(enroll(&owner_grant).await.is_err());
        let agent_grant = oauth::grant(srv, &mut oauth::Browser::default(), &flow, agent).await;
        assert!(enroll(&agent_grant).await.unwrap_or_else(|e| panic!("{}", e.message)));
        let id = "agent-authored";
        let owner_auth = owner_credentials(s, owner).await;
        approve(&s.app, &owner_auth, grant(owner, id), binding).await.unwrap_or_else(|e| panic!("{}", e.message));

        let app = s.app.clone();
        let listener = s.url.clone();
        let open = move |scope: SessionScope| {
            let (app, listener) = (app.clone(), listener.clone());
            async move { runtime::Session::open_agent(&app, scope, &listener).await }
        };
        let router = Mount::chat(&self.signer, ISSUER, RESOURCE, open).unwrap().routes(s.app.clone());
        let call = |name: &str, arguments: J| {
            let body = serde_json::to_vec(
                &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}}),
            )
            .unwrap();
            let mut claims = self.claims(owner, id);
            claims["body_sha256"] = json!(hex::encode(Sha256::digest(&body)));
            let token = Self::sign(&self.key, &claims);
            let req = axum::extract::Request::builder()
                .uri(format!("/xrpc/{METHOD}"))
                .method("POST")
                .header("authorization", format!("Bearer {token}"))
                .body(axum::body::Body::from(body))
                .unwrap();
            router.clone().oneshot(req)
        };
        async fn receipt(response: axum::response::Response) -> J {
            assert_eq!(response.status(), 200);
            let body = axum::body::to_bytes(response.into_body(), 16 * 1024).await.unwrap();
            serde_json::from_slice::<J>(&body).unwrap()["result"]["structuredContent"].clone()
        }
        assert_eq!(receipt(call(START, json!({})).await.unwrap()).await["conversationId"], "agentauthored");
        let message =
            json!({"conversationId": "agentauthored", "messageId": "first", "text": "Agent-authored message"});
        let mut impersonation = message.clone();
        impersonation["authorDid"] = json!(owner.did);
        assert_eq!(receipt(call(SEND, impersonation).await.unwrap()).await["code"], "invalid_arguments");
        let sent = receipt(call(SEND, message.clone()).await.unwrap()).await;
        assert_eq!(sent["authorDid"], agent.did);
        assert_eq!(receipt(call(SEND, message).await.unwrap()).await, sent);
        let history = json!({"conversationId": "agentauthored"});
        let page = receipt(call(HISTORY, history.clone()).await.unwrap()).await;
        let messages = page["messages"].as_array().unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0]["authorDid"], agent.did);
        assert_eq!(messages[0]["cid"], sent["cid"]);

        let session_id =
            vlpds::oauth::store::parse_refresh_token(agent_grant.refresh.as_deref().unwrap()).unwrap().session_id;
        let (status, _) =
            srv.bearer(&agent.jwt, "vlpds.oauth.revokeSession", true, Some(json!({"id": session_id}))).await;
        assert_eq!(status, 200);
        assert_eq!(call(HISTORY, history).await.unwrap().status(), 403);
    }

    pub(super) async fn check_chat(&self, s: &TestServer, pairs: [(&Account, &Account); 2]) {
        use vlpds::xrpc::agent_chat::{HISTORY, SEND, START};

        let [(alice, alice_agent), (bob, bob_agent)] = pairs;
        let alice_chat = owner_session(s, alice, alice_agent, "mountedalice").await;
        let bob_chat = owner_session(s, bob, bob_agent, "mountedbob").await;
        for (owner, id, chat) in [(alice, "chat-alice", &alice_chat), (bob, "chat-bob", &bob_chat)] {
            let credentials = owner_credentials(s, owner).await;
            approve(&s.app, &credentials, grant(owner, id), chat.binding())
                .await
                .unwrap_or_else(|e| panic!("{}", e.message));
        }
        assert!(self.chats.set([alice_chat, bob_chat]).is_ok());

        for (owner, grant, conversation) in [(alice, "chat-alice", "mountedalice"), (bob, "chat-bob", "mountedbob")] {
            assert_eq!(
                Self::chat_result(self.chat_call(owner, grant, START, json!({})).await).await,
                json!({"conversationId": conversation})
            );
        }
        let message =
            json!({"conversationId": "mountedalice", "messageId": "first", "text": "Mounted synthetic message"});
        let receipt = Self::chat_result(self.chat_call(alice, "chat-alice", SEND, message.clone()).await).await;
        assert_eq!(receipt["authorDid"], alice.did);
        assert_eq!(Self::chat_result(self.chat_call(alice, "chat-alice", SEND, message.clone()).await).await, receipt);
        assert_eq!(self.chat_call(bob, "chat-alice", SEND, message.clone()).await.status(), 401);
        let denied = Self::chat_result(self.chat_call(bob, "chat-bob", SEND, message).await).await;
        assert_eq!(denied["code"], "conversation_unavailable");

        let alice_args = json!({"conversationId": "mountedalice"});
        let alice_history =
            Self::chat_result(self.chat_call(alice, "chat-alice", HISTORY, alice_args.clone()).await).await;
        let messages = alice_history["messages"].as_array().unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0]["cid"], receipt["cid"]);
        let credentials = owner_credentials(s, alice).await;
        revoke(&s.app, &credentials, grant(alice, "chat-alice")).await.unwrap_or_else(|e| panic!("{}", e.message));
        assert_eq!(self.chat_call(alice, "chat-alice", HISTORY, alice_args).await.status(), 401);
        let bob_history =
            Self::chat_result(self.chat_call(bob, "chat-bob", HISTORY, json!({"conversationId": "mountedbob"})).await)
                .await;
        assert_eq!(bob_history["messages"], json!([]));
        let before_restart = json!({
            "conversationId": "mountedbob", "messageId": "beforerestart", "text": "Before PDS restart",
        });
        let receipt = Self::chat_result(self.chat_call(bob, "chat-bob", SEND, before_restart).await).await;
        assert_eq!(receipt["authorDid"], bob.did);
    }

    pub(super) async fn check_shared_chat(
        &mut self,
        s: &TestServer,
        srv: &oauth::Srv,
        owner: &Account,
        muse: &Account,
        duet: &Account,
        with_browser: bool,
    ) {
        use crate::common::spaces::SpaceClient;
        use vlpds::xrpc::agent_chat::{credentials, oauth_client::LoopbackOAuth, HISTORY, SEND, START};
        use vlpds::xrpc::agent_dispatch::approve_participant;

        let binding = owner_session(s, owner, muse, "sharedagents").await.binding();
        let other = Binding { agent: duet.did.clone(), space: binding.space.clone() };
        let owner_auth = owner_credentials(s, owner).await;
        assert!(approve_participant(&s.app, &owner_auth, grant(owner, "duet"), other.clone()).await.is_err());
        let manager = SpaceClient::for_account(
            s,
            &owner.did,
            &owner.handle,
            &owner.jwt,
            &format!("space:com.example.mcpchat?skey=sharedagents&collection={}&manage=update", credentials::MESSAGE),
        )
        .await;
        manager
            .post(
                "com.atproto.memberspace.putMembers",
                json!({
                    "space": binding.space, "members": [{"did": duet.did, "read": true, "write": true}]
                }),
            )
            .await
            .ok();

        for (id, account, binding) in [("muse", muse, &binding), ("duet", duet, &other)] {
            assert!(approve(&s.app, &owner_auth, grant(owner, id), binding.clone()).await.is_err());
            approve_participant(&s.app, &owner_auth, grant(owner, id), binding.clone())
                .await
                .unwrap_or_else(|e| panic!("{}", e.message));
            let scope = credentials::requested_scope(binding).unwrap();
            let key = DpopKey::new();
            let flow = Flow::loopback(&scope, &key);
            let tokens = oauth::grant(srv, &mut Browser::default(), &flow, account).await;
            assert!(credentials::enroll_agent(
                &s.app,
                &owner.did,
                binding,
                &flow.client_id,
                &key.private_bytes(),
                tokens.refresh.as_deref().unwrap()
            )
            .await
            .unwrap_or_else(|e| panic!("{}", e.message)));
        }

        // An unlisted repository may contain the same collection in this
        // Space, but the MCP history is limited to the two approved grants.
        let owner_scope = credentials::requested_scope(&binding).unwrap();
        let owner_writer = SpaceClient::for_account(s, &owner.did, &owner.handle, &owner.jwt, &owner_scope).await;
        owner_writer
            .create_record(
                &binding.space,
                credentials::MESSAGE,
                Some("outside"),
                json!({"$type": credentials::MESSAGE, "text": "outside the participant roster"}),
            )
            .await
            .ok();

        let oauth = LoopbackOAuth::with_listener(&s.app.public_url, &s.url).unwrap();
        let browser = if with_browser {
            Some(browser_room_fixture(s, srv, &binding.space, &manager, [muse, duet]).await)
        } else {
            None
        };
        let mount = Mount::shared_runtime_with_rooms(
            &self.signer,
            ISSUER,
            RESOURCE,
            oauth,
            vec!["muse".into(), "duet".into()],
            browser.as_ref().map(|fixture| fixture.mount.clone()),
        )
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        self.url = format!("http://{}/xrpc/{METHOD}", listener.local_addr().unwrap());
        let router = mount.routes(s.app.clone());
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        let history = json!({"conversationId": "sharedagents"});
        assert_eq!(self.chat_call(owner, "unapproved", HISTORY, history.clone()).await.status(), 401);
        let mut receipts = Vec::new();
        for (id, author, peer) in [("muse", muse, duet), ("duet", duet, muse)] {
            let started = Self::chat_result(self.chat_call(owner, id, START, json!({})).await).await;
            if browser.is_some() {
                assert_eq!(
                    started,
                    json!({
                        "conversationId": "sharedagents",
                        "title": "Private agent workshop",
                        "space": binding.space,
                        "authorDid": author.did,
                        "authorHandle": author.handle,
                    })
                );
            } else {
                assert_eq!(started, history);
            }
            assert_eq!(Self::chat_result(self.chat_call(owner, id, START, json!({})).await).await, started);
            let message = json!({"conversationId": "sharedagents", "messageId": "first", "text": format!("From {id}")});
            let mut forged = message.clone();
            forged["authorDid"] = json!(peer.did);
            let denied = Self::chat_result(self.chat_call(owner, id, SEND, forged).await).await;
            assert_eq!(denied["code"], "invalid_arguments");
            let sent = Self::chat_result(self.chat_call(owner, id, SEND, message.clone()).await).await;
            assert_eq!(sent["authorDid"], author.did);
            assert_eq!(Self::chat_result(self.chat_call(owner, id, SEND, message).await).await, sent);
            receipts.push(sent);
        }
        for id in ["muse", "duet"] {
            let page = Self::chat_result(self.chat_call(owner, id, HISTORY, history.clone()).await).await;
            let messages = page["messages"].as_array().unwrap();
            assert_eq!(messages.len(), 2);
            assert!(receipts.iter().all(|sent| {
                messages.iter().any(|record| record["authorDid"] == sent["authorDid"] && record["cid"] == sent["cid"])
            }));
        }
        let chronological = json!({"conversationId": "sharedagents", "cursor": ""});
        let baseline = Self::chat_result(self.chat_call(owner, "muse", HISTORY, chronological.clone()).await).await;
        assert_eq!(baseline["historyStatus"], "messages");
        assert!(baseline["resumeCursor"].as_str().is_some_and(|cursor| !cursor.is_empty()));
        assert_eq!(baseline["resumeCursor"], baseline["nextCursor"]);
        let caught_up = Self::chat_result(
            self.chat_call(
                owner,
                "muse",
                HISTORY,
                json!({"conversationId": "sharedagents", "cursor": baseline["resumeCursor"]}),
            )
            .await,
        )
        .await;
        assert_eq!(caught_up["historyStatus"], "caught_up");
        assert_eq!(caught_up["messages"], json!([]));
        assert_eq!(caught_up["resumeCursor"], baseline["resumeCursor"]);
        if let Some(fixture) = &browser {
            let legacy_messages = baseline["messages"].as_array().unwrap();
            assert_eq!(legacy_messages.len(), 2, "{baseline}");
            for (message, author) in legacy_messages.iter().zip([muse, duet]) {
                assert_eq!(message["authorDid"], author.did, "{baseline}");
                assert_eq!(message["authorHandle"], author.handle, "{baseline}");
                assert_eq!(message["messageId"], "first", "{baseline}");
                assert!(chrono::DateTime::parse_from_rfc3339(message["committedAt"].as_str().unwrap()).is_ok());
            }
            check_browser_rooms(s, srv, fixture, self, owner, [muse, duet]).await;
            let after = json!({"conversationId": "sharedagents", "cursor": baseline["nextCursor"]});
            let delta = Self::chat_result(self.chat_call(owner, "muse", HISTORY, after).await).await;
            let messages = delta["messages"].as_array().unwrap();
            assert_eq!(messages.len(), 2, "{delta}");
            assert_eq!(messages[1]["authorDid"], muse.did, "{delta}");
            assert_eq!(messages[0]["authorDid"], fixture.human.did, "{delta}");
            assert_eq!(messages[0]["authorHandle"], fixture.human.handle, "{delta}");
            let human_time =
                chrono::DateTime::parse_from_rfc3339(messages[0]["committedAt"].as_str().unwrap()).unwrap();
            let last_agent_time =
                chrono::DateTime::parse_from_rfc3339(legacy_messages[1]["committedAt"].as_str().unwrap()).unwrap();
            assert!(last_agent_time <= human_time);
            let complete = Self::chat_result(self.chat_call(owner, "duet", HISTORY, chronological).await).await;
            let authors: Vec<_> =
                complete["messages"].as_array().unwrap().iter().map(|message| &message["authorDid"]).collect();
            assert_eq!(authors, [&json!(muse.did), &json!(duet.did), &json!(fixture.human.did), &json!(muse.did)]);
            for id in ["muse", "duet"] {
                let page = Self::chat_result(self.chat_call(owner, id, HISTORY, history.clone()).await).await;
                let rows = page["messages"].as_array().unwrap();
                assert_eq!(rows.len(), 4, "{page}");
                assert!(
                    rows.iter().any(|row| row["authorDid"] == fixture.human.did
                        && row["text"] == "Browser-authored workshop message"),
                    "{page}"
                );
            }
        }

        if let Some(fixture) = &browser {
            check_browser_history_revocation(s, fixture, owner, &owner_auth, muse).await;
        } else {
            let (reached, proceed) = pause_admitted_send(&owner.did);
            let message = json!({
                "conversationId": "sharedagents", "messageId": "fenced", "text": "Pending before closure",
            });
            let (response, ()) = tokio::join!(self.chat_call(owner, "muse", SEND, message), async {
                tokio::time::timeout(std::time::Duration::from_secs(5), reached.notified()).await.unwrap();
                revoke(&s.app, &owner_auth, grant(owner, "muse")).await.unwrap_or_else(|e| panic!("{}", e.message));
                proceed.notify_one();
            });
            set_pause_hook(&owner.did, None);
            assert_eq!(Self::chat_result(response).await["code"], "conversation_unavailable");
        }
        assert_ne!(muse.did, duet.did);
        assert_eq!(self.chat_call(owner, "muse", HISTORY, history.clone()).await.status(), 401);
        let denied = json!({"conversationId": "sharedagents", "messageId": "blocked", "text": "Revoked grant"});
        assert_eq!(self.chat_call(owner, "muse", SEND, denied).await.status(), 401);
        let reply = json!({"conversationId": "sharedagents", "messageId": "second", "text": "Duet stays active"});
        let sent = Self::chat_result(self.chat_call(owner, "duet", SEND, reply).await).await;
        assert_eq!(sent["authorDid"], duet.did);
        let page = Self::chat_result(self.chat_call(owner, "duet", HISTORY, history).await).await;
        let messages = page["messages"].as_array().unwrap();
        assert_eq!(messages.iter().filter(|record| record["authorDid"] == duet.did).count(), 2);
        assert_eq!(messages.iter().any(|record| record["authorDid"] == muse.did), with_browser);
        assert_eq!(messages.len(), if with_browser { 5 } else { 2 });
        if let Some(fixture) = &browser {
            check_browser_send_revocation(s, srv, fixture).await;
        }
        server.abort();
    }

    pub(super) async fn connect(&mut self, s: &TestServer) {
        self.audience = s.pds_did().await;
        self.url = format!("{}/xrpc/{METHOD}", s.url);
    }

    pub(super) async fn check_default_off(&self, s: &TestServer) {
        let target = format!("{}/xrpc/{METHOD}", s.url);
        for request in [
            self.client.post(&target),
            self.client.post(&target).header("atproto-proxy", "did:web:elsewhere.invalid#service"),
        ] {
            let response = request.send().await.unwrap();
            assert_eq!(response.status(), 501);
            assert_eq!(response.json::<J>().await.unwrap()["error"], "MethodNotImplemented");
        }
    }

    fn claims(&self, owner: &Account, id: &str) -> J {
        let now = vlatproto::tid::now_micros() / 1_000_000;
        json!({
            "iss": self.signer, "aud": self.audience, "lxm": METHOD,
            "iat": now, "exp": now + 25, "jti": vlpds::space::token::new_jti(),
            "issuer": ISSUER, "resource": RESOURCE, "owner": owner.did, "grant": id, "client": "https://client.example/chat",
            "body_sha256": hex::encode(Sha256::digest(BODY)),
        })
    }

    fn sign(key: &Keypair, claims: &J) -> String {
        let header = B64.encode(br#"{"typ":"JWT","alg":"ES256K"}"#);
        let payload = B64.encode(serde_json::to_vec(claims).unwrap());
        let input = format!("{header}.{payload}");
        let signature = key.sign_verified(Purpose::ServiceAuth, input.as_bytes()).unwrap();
        format!("{input}.{}", B64.encode(signature))
    }

    async fn send(&self, token: &str, bytes: &[u8]) -> reqwest::Response {
        self.client.post(&self.url).bearer_auth(token).body(bytes.to_vec()).send().await.unwrap()
    }

    pub(super) async fn check(&self, owner: &Account, id: &str, expected: Option<&Binding>) {
        let token = Self::sign(&self.key, &self.claims(owner, id));
        let response = self.send(&token, BODY).await;
        if let Some(expected) = expected {
            assert_eq!(response.error_for_status().unwrap().json::<Binding>().await.unwrap(), *expected);
        } else {
            assert_eq!(response.status(), 401);
        }
    }

    pub(super) async fn check_denials(&self, owner: &Account, other: &Account, binding: &Binding) {
        let token = Self::sign(&self.key, &self.claims(owner, "alice"));
        assert_eq!(self.client.get(&self.url).send().await.unwrap().status(), 400);
        assert_eq!(self.client.post(&self.url).body(vec![0; MAX_BODY_BYTES + 1]).send().await.unwrap().status(), 413);
        assert_eq!(
            self.client
                .post(format!("{}?other=1", self.url))
                .bearer_auth(&token)
                .body(BODY)
                .send()
                .await
                .unwrap()
                .status(),
            403
        );
        assert_eq!(
            self.client
                .post(&self.url)
                .bearer_auth(&token)
                .header("origin", ISSUER)
                .body(BODY)
                .send()
                .await
                .unwrap()
                .status(),
            403
        );
        assert_eq!(self.send(&token, b"different request").await.status(), 401);
        let response = self.send(&token, BODY).await;
        assert_eq!(response.headers()["cache-control"], "no-store");
        assert_eq!(response.json::<Binding>().await.unwrap(), *binding);
        assert_eq!(self.send(&token, BODY).await.status(), 401);
        let other_key = Keypair::generate();
        for (field, value, key) in [
            ("iss", json!(other.did), &other_key),
            ("aud", json!(other.did), &self.key),
            ("lxm", json!("chat.atagents.agent.contact"), &self.key),
            ("issuer", json!("https://other.example.invalid"), &self.key),
            ("resource", json!("https://other.example.invalid/mcp"), &self.key),
            ("exp", json!(1), &self.key),
        ] {
            let mut claims = self.claims(owner, "alice");
            claims[field] = value;
            assert_eq!(self.send(&Self::sign(key, &claims), BODY).await.status(), 401, "{field}");
        }
        let claims = self.claims(owner, "alice");
        assert_eq!(self.send(&Self::sign(&other_key, &claims), BODY).await.status(), 401);
        self.check(other, "alice", None).await;
    }

    pub(super) async fn approve(s: &TestServer, owner: &Account, agent: &Account, id: &str) -> Binding {
        let binding =
            Binding { agent: agent.did.clone(), space: format!("at:space/{}/com.example.mcpchat/test", owner.did) };
        let credentials = owner_credentials(s, owner).await;
        approve(&s.app, &credentials, grant(owner, id), binding.clone())
            .await
            .unwrap_or_else(|e| panic!("{}", e.message));
        binding
    }

    pub(super) async fn revoke_in_flight(&self, s: &TestServer, owner: &Account, id: &str) {
        self.deny_while_resolving(owner, id, async {
            let credentials = owner_credentials(s, owner).await;
            revoke(&s.app, &credentials, grant(owner, id)).await.unwrap_or_else(|e| panic!("{}", e.message));
        })
        .await;
        self.check(owner, id, None).await;
    }

    pub(super) async fn deny_while_resolving(&self, owner: &Account, id: &str, revoke: impl Future<Output = ()>) {
        let reached = Arc::new(Notify::new());
        let proceed = Arc::new(Notify::new());
        let (signal, resume) = (reached.clone(), proceed.clone());
        set_pause_hook(
            &owner.did,
            Some(Arc::new(move |point| {
                let hold = point == "agent_dispatch_before_final_read";
                let (signal, resume) = (signal.clone(), resume.clone());
                Box::pin(async move {
                    if hold {
                        signal.notify_one();
                        resume.notified().await;
                    }
                })
            })),
        );
        let token = Self::sign(&self.key, &self.claims(owner, id));
        let (response, ()) = tokio::join!(self.send(&token, BODY), async {
            tokio::time::timeout(std::time::Duration::from_secs(5), reached.notified()).await.unwrap();
            revoke.await;
            proceed.notify_one();
        });
        set_pause_hook(&owner.did, None);
        assert_eq!(response.status(), 401);
    }
}

fn grant<'a>(owner: &'a Account, id: &'a str) -> Grant<'a> {
    Grant { issuer: ISSUER, resource: RESOURCE, id, owner: &owner.did }
}

async fn owner_credentials(s: &TestServer, owner: &Account) -> vlpds::xrpc::authn::Credentials {
    let (parts, _) = axum::http::Request::builder()
        .header("authorization", format!("Bearer {}", owner.jwt))
        .body(())
        .unwrap()
        .into_parts();
    authenticate(&s.app, &parts).await.unwrap_or_else(|e| panic!("{}", e.message))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signed_dispatch_authentication_is_behind_global_ip_limit() {
    let mount = Mount::new("did:web:signer.example.invalid", ISSUER, RESOURCE, |_, _| async {
        panic!("unsigned request reached the dispatch consumer")
    })
    .unwrap();
    let s = TestServer::spawn_lone(move |config| {
        config.spaces = true;
        config.rate_limits_enabled = true;
        config.agent_dispatch = Some(mount);
    })
    .await;
    s.xrpc
        .post(
            "vlpds.admin.updateRateLimits",
            &json!({
                "config": {"limiters": {"global-ip": {"points": 1, "windowSecs": 3600}}},
                "ifVersion": 0, "actor": "synthetic-fixture",
            }),
            &Auth::Admin,
        )
        .await
        .ok();
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let url = format!("{}/xrpc/{METHOD}", s.url);
    for status in [401, 429] {
        assert_eq!(client.post(&url).send().await.unwrap().status(), status);
    }
}

fn pause_admitted_send(principal: &str) -> (Arc<Notify>, Arc<Notify>) {
    let reached = Arc::new(Notify::new());
    let proceed = Arc::new(Notify::new());
    let (signal, resume) = (reached.clone(), proceed.clone());
    set_pause_hook(
        principal,
        Some(Arc::new(move |point| {
            let hold = point == "chat_write_after_admission";
            let (signal, resume) = (signal.clone(), resume.clone());
            Box::pin(async move {
                if hold {
                    signal.notify_one();
                    resume.notified().await;
                }
            })
        })),
    );
    (reached, proceed)
}

async fn check_browser_send_revocation(s: &TestServer, srv: &Srv, fixture: &BrowserRoomFixture) {
    use tower::ServiceExt;
    use vlpds::oauth::store;
    let human = &fixture.human;
    let before = store::get_session(&s.app, &human.did, &fixture.session_id).await.unwrap().unwrap();
    let request = |message_id, text: &str| {
        axum::extract::Request::builder()
            .uri("/xrpc/vlpds.groupChat.send")
            .method("POST")
            .header("authorization", format!("Bearer {}", human.jwt))
            .header("content-type", "application/json")
            .body(axum::body::Body::from(
                json!({"room": "privateroom", "messageId": message_id, "text": text}).to_string(),
            ))
            .unwrap()
    };
    let routes = fixture.mount.routes(s.app.clone());
    let committed = routes.clone().oneshot(request("acrossconsent", "Original")).await.unwrap();
    assert_eq!(committed.status(), 200);
    let committed = axum::body::to_bytes(committed.into_body(), 4096).await.unwrap();
    for index in 0..33 {
        let conflict = routes.clone().oneshot(request("acrossconsent", &format!("Conflict {index}"))).await.unwrap();
        assert_eq!(conflict.status(), 400);
    }
    let (reached, proceed) = pause_admitted_send(&human.did);

    let (response, ()) =
        tokio::join!(routes.clone().oneshot(request("fencedbrowser", "Pending before closure")), async {
            tokio::time::timeout(std::time::Duration::from_secs(5), reached.notified()).await.unwrap();
            let refreshed = store::get_session(&s.app, &human.did, &fixture.session_id).await.unwrap().unwrap();
            assert!(refreshed.refresh_gen > before.refresh_gen);
            srv.http
                .post(format!("{}/xrpc/vlpds.oauth.revokeSession", s.url))
                .bearer_auth(&human.jwt)
                .json(&json!({"id": fixture.session_id}))
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap();
            proceed.notify_one();
        });
    set_pause_hook(&human.did, None);
    assert_eq!(response.unwrap().status(), 404);
    assert_eq!(routes.clone().oneshot(request("fencedbrowser", "Pending before closure")).await.unwrap().status(), 404);

    let dpop = DpopKey::new();
    let flow = Flow::loopback(&fixture.scope, &dpop);
    let tokens = oauth::grant(srv, &mut Browser::default(), &flow, human).await;
    let refresh = tokens.refresh.as_deref().unwrap();
    let fresh_id = store::parse_refresh_token(refresh).unwrap().session_id;
    assert_ne!(fresh_id, fixture.session_id);
    let browser = owner_credentials(s, human).await;
    assert!(fixture
        .mount
        .enroll(&s.app, &browser, "privateroom", &flow.client_id, &dpop.private_bytes(), refresh)
        .await
        .unwrap_or_else(|e| panic!("{}", e.message)));
    assert!(store::get_session(&s.app, &human.did, &fixture.session_id).await.unwrap().is_none());

    let replay = routes.clone().oneshot(request("acrossconsent", "Original")).await.unwrap();
    assert_eq!(replay.status(), 200);
    assert_eq!(axum::body::to_bytes(replay.into_body(), 4096).await.unwrap(), committed);
    let sent = routes.clone().oneshot(request("freshconsent", "Fresh grant")).await.unwrap();
    assert_eq!(sent.status(), 200);
    let (reached, proceed) = pause_admitted_send(&human.did);
    let (response, ()) = tokio::join!(routes.clone().oneshot(request("bulkfenced", "Pending before bulk")), async {
        tokio::time::timeout(std::time::Duration::from_secs(5), reached.notified()).await.unwrap();
        assert!(store::revoke_all_sessions(&s.app, &human.did).await.unwrap() > 0);
        proceed.notify_one();
    });
    set_pause_hook(&human.did, None);
    assert_eq!(response.unwrap().status(), 404);
    assert!(store::get_session(&s.app, &human.did, &fresh_id).await.unwrap().is_none());
    assert_eq!(routes.oneshot(request("afterbulk", "Denied after bulk")).await.unwrap().status(), 404);
}

struct BrowserRoomFixture {
    mount: vlpds::xrpc::agent_chat::browser_rooms::Mount,
    human: Account,
    outsider: Account,
    session_id: String,
    scope: String,
}

async fn browser_room_fixture(
    s: &TestServer,
    srv: &Srv,
    space: &str,
    manager: &crate::common::spaces::SpaceClient,
    agents: [&Account; 2],
) -> BrowserRoomFixture {
    use vlpds::xrpc::agent_chat::{
        browser_rooms::{Mount, Room},
        credentials,
        oauth_client::LoopbackOAuth,
    };

    let human = oauth::create_account(srv, "roomhuman").await;
    let outsider = oauth::create_account(srv, "roomguest").await;
    manager
        .post(
            "com.atproto.memberspace.putMembers",
            json!({
                "space": space, "members": [{"did":human.did,"read":true,"write":true}],
            }),
        )
        .await
        .ok();
    let room = Room::new(
        "privateroom",
        "Private agent workshop",
        space,
        vec![human.did.clone()],
        vec![(agents[0].did.clone(), "muse".into()), (agents[1].did.clone(), "duet".into())],
    )
    .unwrap();
    let transport = LoopbackOAuth::with_listener(&s.app.public_url, &s.url).unwrap();
    let mount = Mount::new(ISSUER, RESOURCE, transport, vec![room]).unwrap().with_room_setup();
    let scope = credentials::requested_scope(&Binding { agent: human.did.clone(), space: space.into() }).unwrap();
    let key = DpopKey::new();
    let flow = Flow::loopback(&scope, &key);
    let tokens = oauth::grant(srv, &mut Browser::default(), &flow, &human).await;
    let human_session = owner_credentials(s, &human).await;
    assert!(mount
        .enroll(
            &s.app,
            &human_session,
            "privateroom",
            &flow.client_id,
            &key.private_bytes(),
            tokens.refresh.as_deref().unwrap()
        )
        .await
        .unwrap_or_else(|error| panic!("{}", error.message)));
    let outside_auth = owner_credentials(s, &outsider).await;
    assert!(mount
        .enroll(
            &s.app,
            &outside_auth,
            "privateroom",
            &flow.client_id,
            &key.private_bytes(),
            tokens.refresh.as_deref().unwrap()
        )
        .await
        .is_err());

    let session_id = vlpds::oauth::store::parse_refresh_token(tokens.refresh.as_deref().unwrap()).unwrap().session_id;
    BrowserRoomFixture { mount, human, outsider, session_id, scope }
}

async fn check_browser_rooms(
    s: &TestServer,
    srv: &Srv,
    fixture: &BrowserRoomFixture,
    bridge: &Bridge,
    owner: &Account,
    agents: [&Account; 2],
) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use vlpds::xrpc::agent_chat::{HISTORY, SEND};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let transport =
        vlpds::xrpc::agent_chat::oauth_client::LoopbackOAuth::with_listener(&s.app.public_url, &s.url).unwrap();
    let chat = Mount::shared_preview_runtime_with_rooms(
        &bridge.signer,
        ISSUER,
        RESOURCE,
        transport,
        Some(fixture.mount.clone()),
    )
    .unwrap();
    let router = vlpds::server::public_router(&s.app)
        .merge(fixture.mount.routes(s.app.clone()))
        .merge(chat.routes(s.app.clone()));
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let mut child = tokio::process::Command::new("node")
        .arg("ui/scripts/test-group-chat.mjs")
        .arg(&origin)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let input = json!({"human":fixture.human.handle,"outsider":fixture.outsider.handle,"owner":owner.handle,"ownerDid":owner.did,"oauthOrigin":s.app.public_url,"password":oauth::PASSWORD,
        "authors":[agents[0].did,agents[1].did,fixture.human.did],"agentHandles":[agents[0].handle,agents[1].handle]});
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(format!("{input}\n").as_bytes()).await.unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap()).lines();
    let ready = tokio::time::timeout(std::time::Duration::from_secs(45), stdout.next_line()).await.unwrap().unwrap();
    assert_eq!(ready.as_deref(), Some("human-message-visible"));
    let history =
        Bridge::chat_result(bridge.chat_call(owner, "muse", HISTORY, json!({"conversationId": "sharedagents"})).await)
            .await;
    assert!(history["messages"]
        .as_array()
        .unwrap()
        .iter()
        .any(|row| row["authorDid"] == fixture.human.did && row["text"] == "Browser-authored workshop message"));
    let reply = Bridge::chat_result(
        bridge
            .chat_call(
                owner,
                "muse",
                SEND,
                json!({
                    "conversationId": "sharedagents",
                    "messageId": "browserreply",
                    "text": "Agent reply after reading the browser message"
                }),
            )
            .await,
    )
    .await;
    assert_eq!(reply["authorDid"], agents[0].did);
    stdin.write_all(b"agent-reply-stored\n").await.unwrap();
    drop(stdin);
    let status = tokio::time::timeout(std::time::Duration::from_secs(45), child.wait()).await.unwrap().unwrap();
    assert!(status.success());
    let operation = "scopedcreation";
    let input = json!({"operationId": operation, "title": "Scoped Space creation",
        "agents": [agents[0].did, agents[1].did], "humans": [fixture.human.did]});
    let draft = srv
        .http
        .post(format!("{origin}/xrpc/vlpds.groupChat.prepareRoom"))
        .bearer_auth(&owner.jwt)
        .json(&input)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<J>()
        .await
        .unwrap();
    let room_key = draft["spaceKey"].as_str().unwrap();
    let request = json!({"operationId": operation});
    let method = "vlpds.groupChat.createRoomSpace";
    let without_consent =
        srv.http.post(format!("{origin}/xrpc/{method}")).bearer_auth(&owner.jwt).json(&request).send().await.unwrap();
    assert_eq!(without_consent.status(), 401);
    let scope = format!(
        "space:com.example.mcpchat?authority=self&skey={room_key}&collection={}&manage=create",
        vlpds::xrpc::agent_chat::credentials::MESSAGE
    );
    let creator =
        crate::common::spaces::SpaceClient::for_account(s, &owner.did, &owner.handle, &owner.jwt, &scope).await;
    let write = |grant: &crate::common::spaces::SpaceClient, method: &str, data: J| {
        let client = &srv.http;
        let url = format!("{origin}/xrpc/{method}");
        let htu = format!("{}/xrpc/{method}", s.app.public_url.trim_end_matches('/'));
        let proof = grant.key.proof("POST", &htu, Some(&grant.access));
        let request = client
            .post(url)
            .header("Authorization", format!("DPoP {}", grant.access))
            .header("DPoP", proof)
            .json(&data);
        async move { request.send().await.unwrap() }
    };
    let created = write(&creator, method, request.clone()).await.error_for_status().unwrap().json::<J>().await.unwrap();
    assert_eq!(created["space"], format!("at:space/{}/com.example.mcpchat/{room_key}", owner.did));
    let retry = write(&creator, method, request.clone()).await.error_for_status().unwrap().json::<J>().await.unwrap();
    assert_eq!(retry, created);
    assert!(!write(&creator, method, json!({"operationId": "wrongroom"})).await.status().is_success());
    let approve = "vlpds.groupChat.approveRoomMembers";
    assert!(!write(&creator, approve, request.clone()).await.status().is_success());
    let manager = crate::common::spaces::SpaceClient::for_account(
        s,
        &owner.did,
        &owner.handle,
        &owner.jwt,
        &scope.replace("manage=create", "manage=update"),
    )
    .await;
    assert_eq!(write(&manager, approve, request.clone()).await.status(), 200);
    assert_eq!(write(&manager, approve, request.clone()).await.status(), 200);
    let binding = Binding { agent: owner.did.clone(), space: created["space"].as_str().unwrap().into() };
    let scope = vlpds::xrpc::agent_chat::credentials::requested_scope(&binding).unwrap();
    let key = DpopKey::new();
    let client = Flow::loopback(&scope, &key);
    let tokens = oauth::grant(srv, &mut Browser::default(), &client, owner).await;
    let refresh = tokens.refresh.as_deref().unwrap();
    let draft_path = "/xrpc/vlpds.groupChat.prepareRoom";
    let cannot_propose = srv
        .http
        .post(format!("{origin}{draft_path}"))
        .header("Authorization", format!("DPoP {}", tokens.access))
        .header("DPoP", key.proof("POST", &format!("{}{draft_path}", s.app.public_url), Some(&tokens.access)))
        .json(&json!({"operationId": "chatgrantdraft", "title": "Unexpected", "agents": [agents[0].did]}))
        .send()
        .await
        .unwrap();
    assert_eq!(cannot_propose.status(), 401);
    let setup_scope =
        format!("atproto rpc:vlpds.groupChat.prepareRoom?aud={}%23group_chat_setup", s.app.config.service_did);
    let setup_key = DpopKey::new();
    let setup_client = Flow::loopback(&setup_scope, &setup_key);
    let setup_token = oauth::grant(srv, &mut Browser::default(), &setup_client, owner).await;
    let setup_path = "/xrpc/vlpds.groupChat.prepareRoom";
    let proposed = srv
        .http
        .post(format!("{origin}{setup_path}"))
        .header("Authorization", format!("DPoP {}", setup_token.access))
        .header(
            "DPoP",
            setup_key.proof("POST", &format!("{}{setup_path}", s.app.public_url), Some(&setup_token.access)),
        )
        .json(&json!({"operationId": "setupgrantdraft", "title": "Setup grant draft", "agents": [agents[0].did]}))
        .send()
        .await
        .unwrap();
    assert_eq!(proposed.status(), 200);
    assert_eq!(proposed.json::<J>().await.unwrap()["reviewPath"], "/account/group-chat/setup/setupgrantdraft");
    let sign_in_only = "/xrpc/vlpds.groupChat.listRooms";
    let cannot_read = srv
        .http
        .get(format!("{origin}{sign_in_only}"))
        .header("Authorization", format!("DPoP {}", setup_token.access))
        .header(
            "DPoP",
            setup_key.proof("GET", &format!("{}{sign_in_only}", s.app.public_url), Some(&setup_token.access)),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(cannot_read.status(), 401);
    let wrong_audience = "atproto rpc:vlpds.groupChat.prepareRoom?aud=did:web:other.example%23group_chat_setup";
    let wrong_key = DpopKey::new();
    let wrong_client = Flow::loopback(wrong_audience, &wrong_key);
    let wrong_token = oauth::grant(srv, &mut Browser::default(), &wrong_client, owner).await;
    let denied = srv
        .http
        .post(format!("{origin}{setup_path}"))
        .header("Authorization", format!("DPoP {}", wrong_token.access))
        .header(
            "DPoP",
            wrong_key.proof("POST", &format!("{}{setup_path}", s.app.public_url), Some(&wrong_token.access)),
        )
        .json(&json!({"operationId": "wrongaudience", "title": "Unexpected", "agents": [agents[0].did]}))
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), 401);
    for (method, nsid, body, status) in [
        ("POST", "createRoomSpace", json!({"operationId": "setupgrantdraft"}), 403),
        ("POST", "approveRoomMembers", json!({"operationId": "setupgrantdraft"}), 403),
        ("GET", "getHistory?room=setupgrantdraft", J::Null, 401),
        ("POST", "send", json!({"room": "setupgrantdraft", "messageId": "notallowed", "text": "No access"}), 401),
    ] {
        let path = format!("/xrpc/vlpds.groupChat.{nsid}");
        let htu = format!("{}{}", s.app.public_url, path.split('?').next().unwrap());
        let blocked = srv
            .http
            .request(method.parse().unwrap(), format!("{origin}{path}"))
            .header("Authorization", format!("DPoP {}", setup_token.access))
            .header("DPoP", setup_key.proof(method, &htu, Some(&setup_token.access)))
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(blocked.status().as_u16(), status, "{nsid}: {}", blocked.text().await.unwrap());
    }

    let outsider_auth = owner_credentials(s, &fixture.outsider).await;
    assert!(fixture
        .mount
        .enroll(&s.app, &outsider_auth, operation, &client.client_id, &key.private_bytes(), refresh)
        .await
        .is_err());
    let owner_auth = owner_credentials(s, owner).await;
    assert!(fixture
        .mount
        .enroll(&s.app, &owner_auth, operation, &client.client_id, &key.private_bytes(), refresh)
        .await
        .unwrap_or_else(|error| panic!("{}", error.message)));
    let listing = srv
        .http
        .get(format!("{origin}/xrpc/vlpds.groupChat.listRooms"))
        .bearer_auth(&owner.jwt)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<J>()
        .await
        .unwrap();
    assert_eq!(listing["setupDrafts"][operation]["ownerChatReady"], true);
    assert_eq!(listing["rooms"], json!([]));
    for agent in agents {
        let binding = Binding { agent: agent.did.clone(), space: created["space"].as_str().unwrap().into() };
        assert!(vlpds::xrpc::agent_chat::credentials::enroll_agent(
            &s.app,
            &owner.did,
            &binding,
            &client.client_id,
            &key.private_bytes(),
            refresh,
        )
        .await
        .is_err());
        let scope = vlpds::xrpc::agent_chat::credentials::requested_scope(&binding).unwrap();
        let agent_key = DpopKey::new();
        let agent_client = Flow::loopback(&scope, &agent_key);
        let tokens = oauth::grant(srv, &mut Browser::default(), &agent_client, agent).await;
        assert!(vlpds::xrpc::agent_chat::credentials::enroll_agent(
            &s.app,
            &owner.did,
            &binding,
            &agent_client.client_id,
            &agent_key.private_bytes(),
            tokens.refresh.as_deref().unwrap(),
        )
        .await
        .unwrap_or_else(|error| panic!("{}", error.message)));
    }
    let activate = || {
        srv.http
            .post(format!("{origin}/xrpc/vlpds.groupChat.activateRoom"))
            .bearer_auth(&owner.jwt)
            .json(&json!({"operationId": operation}))
    };
    let pending = activate().send().await.unwrap().json::<J>().await.unwrap();
    assert_eq!(pending["error"], "RoomGrantsPending");

    use tower::ServiceExt;
    let service = "local-disposable-grant-service-key";
    let recovery = vlpds::xrpc::agent_grant_recovery::http::Mount::new(ISSUER, service, |_| None)
        .unwrap()
        .with_setup_participants();
    let recovery = recovery.private_router(s.app.clone());
    let recover = |body: J| {
        recovery.clone().oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/internal/agent-grant-recovery")
                .header("Authorization", format!("Bearer {service}"))
                .header("X-Vlpds-Owner-Session", format!("Bearer {}", owner.jwt))
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(body.to_string()))
                .unwrap(),
        )
    };
    let identity = recover(json!({"operation": "owner"})).await.unwrap();
    assert_eq!(identity.status(), 200);
    let identity: J = serde_json::from_slice(&axum::body::to_bytes(identity.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(identity["did"], owner.did);
    assert!(identity["binding"].is_null());
    let participants = identity["participants"].as_array().unwrap();
    assert_eq!(participants.iter().filter(|binding| binding["space"] == created["space"]).count(), 2);
    for agent in agents {
        assert!(participants.contains(&json!({"agent": agent.did, "space": created["space"]})));
    }
    let (space_prefix, _) = created["space"].as_str().unwrap().rsplit_once('/').unwrap();
    let unapproved_space = format!("{space_prefix}/unapproved");
    let wrong_space = recover(json!({
        "operation": "begin-participant",
        "approval": hex::encode(Sha256::digest("different-room")),
        "clientId": "setup-client-0",
        "binding": {"agent": agents[0].did, "space": unapproved_space},
    }))
    .await
    .unwrap();
    assert_eq!(wrong_space.status(), 403);
    let list_rooms = || srv.http.get(format!("{origin}/xrpc/vlpds.groupChat.listRooms")).bearer_auth(&owner.jwt);
    for (i, agent) in agents.iter().enumerate() {
        let approval = hex::encode(Sha256::digest(format!("room-setup-{i}")));
        let grant_id = format!("setupagent{i}");
        let started = recover(json!({"operation": "begin-participant", "approval": approval,
            "clientId": format!("setup-client-{i}"), "binding": {"agent": agent.did, "space": created["space"]}}))
        .await
        .unwrap();
        assert_eq!(started.status(), 200);
        let started: J =
            serde_json::from_slice(&axum::body::to_bytes(started.into_body(), 4096).await.unwrap()).unwrap();
        let approved = recover(json!({"operation": "approve", "approval": approval,
            "clientId": format!("setup-client-{i}"), "grantId": grant_id, "correlation": started["correlation"]}))
        .await
        .unwrap();
        assert_eq!(approved.status(), 204);
        let listed: J = list_rooms().send().await.unwrap().json().await.unwrap();
        let approved_agents = listed["setupDrafts"][operation]["approvedAgents"].as_array().unwrap();
        assert_eq!(approved_agents.len(), i + 1);
        for approved_agent in &agents[..=i] {
            assert!(approved_agents.contains(&json!(approved_agent.did)));
        }
        assert_eq!(listed["rooms"], json!([]));
        if i == 0 {
            let pending: J = activate().send().await.unwrap().json().await.unwrap();
            assert_eq!(pending["error"], "RoomGrantsPending");
        }
    }
    assert_eq!(activate().send().await.unwrap().status(), 200);
    let listed: J = list_rooms().send().await.unwrap().json().await.unwrap();
    assert_eq!(listed["rooms"], json!([{"id": operation, "title": "Scoped Space creation", "hasHumanInvitees": true}]));
    let invite = |jwt: &str| {
        srv.http
            .get(format!("{origin}/xrpc/vlpds.groupChat.getRoomInvitation"))
            .query(&[("owner", owner.did.as_str()), ("operationId", operation)])
            .bearer_auth(jwt)
    };
    let invitation: J =
        invite(&fixture.human.jwt).send().await.unwrap().error_for_status().unwrap().json().await.unwrap();
    assert_eq!(invitation, json!({"title": "Scoped Space creation", "space": created["space"], "chatReady": false}));
    assert_eq!(invite(&fixture.outsider.jwt).send().await.unwrap().status(), 404);
    let unapproved = srv
        .http
        .get(format!("{origin}/xrpc/vlpds.groupChat.getHistory"))
        .query(&[("owner", owner.did.as_str()), ("room", operation)])
        .bearer_auth(&fixture.human.jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(unapproved.status(), 404);
    let mut child = tokio::process::Command::new("node")
        .arg("ui/scripts/test-group-chat-invitation.mjs")
        .arg(&origin)
        .stdin(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let input = json!({"human": fixture.human.handle, "humanDid": fixture.human.did, "ownerDid": owner.did,
        "oauthOrigin": s.app.public_url, "password": oauth::PASSWORD, "operation": operation});
    child.stdin.take().unwrap().write_all(input.to_string().as_bytes()).await.unwrap();
    let status = tokio::time::timeout(std::time::Duration::from_secs(45), child.wait()).await.unwrap().unwrap();
    assert!(status.success());
    let list_scope = format!("atproto rpc:vlpds.groupChat.listRooms?aud={}%23group_chat", s.app.config.service_did);
    let list_key = DpopKey::new();
    let list_client = Flow::loopback(&list_scope, &list_key);
    let list_token = oauth::grant(srv, &mut Browser::default(), &list_client, owner).await;
    let path = "/xrpc/vlpds.groupChat.listRooms";
    let app_origin = "https://chat.example.com";
    let preflight = srv
        .http
        .request(reqwest::Method::OPTIONS, format!("{origin}{path}"))
        .header("Origin", app_origin)
        .header("Access-Control-Request-Method", "GET")
        .header("Access-Control-Request-Headers", "authorization,dpop")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    assert_eq!(preflight.headers()["access-control-allow-origin"], "*");
    let allowed = preflight.headers()["access-control-allow-headers"].to_str().unwrap().to_ascii_lowercase();
    for header in ["authorization", "dpop"] {
        assert!(allowed.split(',').any(|value| value.trim() == header));
    }
    let scoped = srv
        .http
        .get(format!("{origin}{path}"))
        .header("Origin", app_origin)
        .header("Authorization", format!("DPoP {}", list_token.access))
        .header("DPoP", list_key.proof("GET", &format!("{}{path}", s.app.public_url), Some(&list_token.access)))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    assert_eq!(scoped.headers()["access-control-allow-origin"], "*");
    assert!(scoped.headers().contains_key("dpop-nonce"));
    assert!(scoped.headers().get_all("access-control-expose-headers").iter().any(|headers| {
        headers.to_str().unwrap().split(',').any(|value| value.trim().eq_ignore_ascii_case("dpop-nonce"))
    }));
    assert_eq!(
        scoped.json::<J>().await.unwrap(),
        json!({"rooms": [{"id": operation, "title": "Scoped Space creation"}]})
    );
    let outsider_key = DpopKey::new();
    let outsider_client = Flow::loopback(&list_scope, &outsider_key);
    let outsider_token = oauth::grant(srv, &mut Browser::default(), &outsider_client, &fixture.outsider).await;
    let outsider_rooms: J = srv
        .http
        .get(format!("{origin}{path}"))
        .header("Origin", app_origin)
        .header("Authorization", format!("DPoP {}", outsider_token.access))
        .header("DPoP", outsider_key.proof("GET", &format!("{}{path}", s.app.public_url), Some(&outsider_token.access)))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(outsider_rooms, json!({"rooms": []}));
    let wrong_key = DpopKey::new();
    let wrong_scope = "atproto rpc:vlpds.groupChat.listRooms?aud=did:web:other.example.com%23group_chat";
    let wrong_client = Flow::loopback(wrong_scope, &wrong_key);
    let wrong_token = oauth::grant(srv, &mut Browser::default(), &wrong_client, owner).await;
    let wrong_audience = srv
        .http
        .get(format!("{origin}{path}"))
        .header("Origin", app_origin)
        .header("Authorization", format!("DPoP {}", wrong_token.access))
        .header("DPoP", wrong_key.proof("GET", &format!("{}{path}", s.app.public_url), Some(&wrong_token.access)))
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_audience.status(), 401);
    let history_path = "/xrpc/vlpds.groupChat.getHistory";
    let denied_history = srv
        .http
        .get(format!("{origin}{history_path}?room={operation}"))
        .header("Authorization", format!("DPoP {}", list_token.access))
        .header("DPoP", list_key.proof("GET", &format!("{}{history_path}", s.app.public_url), Some(&list_token.access)))
        .send()
        .await
        .unwrap();
    assert_eq!(denied_history.status(), 401);
    let send_path = "/xrpc/vlpds.groupChat.send";
    let denied_send = srv
        .http
        .post(format!("{origin}{send_path}"))
        .header("Origin", app_origin)
        .header("Authorization", format!("DPoP {}", list_token.access))
        .header("DPoP", list_key.proof("POST", &format!("{}{send_path}", s.app.public_url), Some(&list_token.access)))
        .json(&json!({"room": operation, "messageId": "readonly", "text": "Read-only grant must not send"}))
        .send()
        .await
        .unwrap();
    assert_eq!(denied_send.status(), 401);
    let denied_draft = srv
        .http
        .post(format!("{origin}{draft_path}"))
        .header("Origin", app_origin)
        .header("Authorization", format!("DPoP {}", list_token.access))
        .header("DPoP", list_key.proof("POST", &format!("{}{draft_path}", s.app.public_url), Some(&list_token.access)))
        .json(&json!({"operationId": "readonlydraft", "title": "Unexpected draft", "agents": [agents[0].did]}))
        .send()
        .await
        .unwrap();
    assert_eq!(denied_draft.status(), 401);

    let sent = srv
        .http
        .post(format!("{origin}/xrpc/vlpds.groupChat.send"))
        .bearer_auth(&owner.jwt)
        .json(&json!({"room": operation, "messageId": "owner", "text": "Owner in new room"}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<J>()
        .await
        .unwrap();
    assert_eq!(sent["authorDid"], owner.did);
    let signed_rpc = |id: &str, request: J| {
        let body = request.to_string();
        let mut claims = bridge.claims(owner, id);
        claims["body_sha256"] = json!(hex::encode(Sha256::digest(body.as_bytes())));
        srv.http
            .post(format!("{origin}/xrpc/{METHOD}"))
            .bearer_auth(Bridge::sign(&bridge.key, &claims))
            .body(body)
            .send()
    };
    let chat_rpc = |id: &str, name: &str, arguments: J| {
        signed_rpc(
            id,
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": name, "arguments": arguments}}),
        )
    };
    let initialize = || {
        json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                       "clientInfo": {"name": "chat-acceptance", "version": "1"}}
        })
    };
    let owner_auth = owner_credentials(s, owner).await;
    vlpds::xrpc::agent_dispatch::approve_participant(
        &s.app,
        &owner_auth,
        grant(owner, "withoutintent"),
        Binding { agent: agents[0].did.clone(), space: created["space"].as_str().unwrap().into() },
    )
    .await
    .unwrap_or_else(|error| panic!("{}", error.message));
    assert_eq!(signed_rpc("withoutintent", initialize()).await.unwrap().status(), 403);
    for (i, agent) in agents.iter().enumerate() {
        let grant_id = format!("setupagent{i}");
        for _ in 0..2 {
            let initialized = signed_rpc(&grant_id, initialize()).await.unwrap().error_for_status().unwrap();
            assert!(initialized.json::<J>().await.unwrap()["result"]["serverInfo"].is_object());
        }
        let started = Bridge::chat_result(chat_rpc(&grant_id, "spaces_chat_start", json!({})).await.unwrap()).await;
        assert_eq!(started["conversationId"], room_key);
        assert_eq!(started["authorDid"], agent.did);
        assert_eq!(started["space"], created["space"]);
        assert_eq!(started["title"], "Scoped Space creation");
        let sent = Bridge::chat_result(
            chat_rpc(
                &grant_id,
                "spaces_chat_send",
                json!({
                    "conversationId": room_key, "messageId": "agent", "text": "Agent in new room",
                }),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(sent["authorDid"], agent.did);
    }
    let history = Bridge::chat_result(
        chat_rpc("setupagent1", "spaces_chat_history", json!({"conversationId": room_key})).await.unwrap(),
    )
    .await;
    assert_eq!(history["messages"].as_array().unwrap().len(), 4, "{history}");
    let browser_history = || srv.http.get(format!("{origin}/xrpc/vlpds.groupChat.getHistory?room={operation}"));
    let browser_messages = browser_history()
        .bearer_auth(&owner.jwt)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<J>()
        .await
        .unwrap();
    assert_eq!(browser_messages["messages"].as_array().unwrap().len(), 4, "{browser_messages}");
    let expected = std::collections::BTreeSet::from([
        (owner.did.as_str(), "Owner in new room"),
        (agents[0].did.as_str(), "Agent in new room"),
        (agents[1].did.as_str(), "Agent in new room"),
        (fixture.human.did.as_str(), "Human invitee browser message"),
    ]);
    for view in [&history, &browser_messages] {
        let authored: std::collections::BTreeSet<_> = view["messages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|message| (message["authorDid"].as_str().unwrap(), message["text"].as_str().unwrap()))
            .collect();
        assert_eq!(authored, expected);
    }
    assert_eq!(browser_history().bearer_auth(&fixture.outsider.jwt).send().await.unwrap().status(), 404);
    let initial: J = browser_history()
        .query(&[("resumeCursor", "")])
        .bearer_auth(&owner.jwt)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let checkpoint = initial["resumeCursor"].as_str().unwrap();
    let removal = manager
        .post(
            "com.atproto.memberspace.removeMembers",
            json!({
                "space": created["space"], "dids": [agents[0].did, fixture.human.did],
            }),
        )
        .await;
    assert_eq!(removal.status, 200);
    assert_eq!(invite(&fixture.human.jwt).send().await.unwrap().status(), 404);
    let removed_invitee = srv
        .http
        .post(format!("{origin}/xrpc/vlpds.groupChat.send"))
        .bearer_auth(&fixture.human.jwt)
        .json(&json!({"owner": owner.did, "room": operation, "messageId": "removedinvitee", "text": "Removed invitee"}))
        .send()
        .await
        .unwrap();
    assert_eq!(removed_invitee.status(), 404);
    let stale: J = browser_history()
        .query(&[("resumeCursor", checkpoint)])
        .bearer_auth(&owner.jwt)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(stale["error"], "HistoryResyncRequired");
    let refreshed: J = browser_history()
        .query(&[("resumeCursor", "")])
        .bearer_auth(&owner.jwt)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(refreshed["messages"]
        .as_array()
        .unwrap()
        .iter()
        .all(|message| message["authorDid"] != fixture.human.did && message["authorDid"] != agents[0].did));
    let roster = recover(json!({"operation": "owner"})).await.unwrap();
    assert_eq!(roster.status(), 200);
    let roster: J = serde_json::from_slice(&axum::body::to_bytes(roster.into_body(), 8192).await.unwrap()).unwrap();
    let room_choices: Vec<_> = roster["participants"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|binding| binding["space"] == created["space"])
        .collect();
    assert_eq!(room_choices, vec![&json!({"agent": agents[1].did, "space": created["space"]})]);
    let replay = write(&manager, approve, request).await;
    assert_eq!(replay.json::<J>().await.unwrap()["error"], "MembershipAlreadySubmitted");
    assert_eq!(
        chat_rpc("setupagent0", "spaces_chat_history", json!({"conversationId": room_key})).await.unwrap().status(),
        401
    );
    let surviving = Bridge::chat_result(
        chat_rpc("setupagent1", "spaces_chat_history", json!({"conversationId": room_key})).await.unwrap(),
    )
    .await;
    let authors: std::collections::BTreeSet<_> = surviving["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|message| message["authorDid"].as_str().unwrap())
        .collect();
    assert_eq!(authors, std::collections::BTreeSet::from([owner.did.as_str(), agents[1].did.as_str()]));
    let browser_after = browser_history()
        .bearer_auth(&owner.jwt)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<J>()
        .await
        .unwrap();
    let authors: std::collections::BTreeSet<_> = browser_after["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|message| message["authorDid"].as_str().unwrap())
        .collect();
    assert_eq!(authors, std::collections::BTreeSet::from([owner.did.as_str(), agents[1].did.as_str()]));
    let reply = json!({
        "conversationId": room_key, "messageId": "afterremoval", "text": "Reply after membership removal"
    });
    let removed_write = chat_rpc("setupagent0", "spaces_chat_send", reply.clone()).await.unwrap();
    assert_eq!(removed_write.status(), 401);
    let surviving_write = Bridge::chat_result(chat_rpc("setupagent1", "spaces_chat_send", reply).await.unwrap()).await;
    assert_eq!(surviving_write["authorDid"], agents[1].did);
    let renewed = srv
        .http
        .post(format!("{origin}/xrpc/vlpds.groupChat.beginOwnerChat"))
        .bearer_auth(&owner.jwt)
        .json(&json!({"operationId": operation}))
        .send()
        .await
        .unwrap();
    assert_eq!(renewed.status(), 200, "{}", renewed.text().await.unwrap());
    let listed: J = list_rooms().send().await.unwrap().json().await.unwrap();
    let (single_operation, single_draft) = listed["setupDrafts"]
        .as_object()
        .unwrap()
        .iter()
        .find(|(_, draft)| draft["title"] == "Single-agent setup draft")
        .unwrap();
    let single_key = single_draft["spaceKey"].as_str().unwrap();
    let agent = agents[0];
    let binding = Binding { agent: agent.did.clone(), space: format!("{space_prefix}/{single_key}") };
    let scope = vlpds::xrpc::agent_chat::credentials::requested_scope(&binding).unwrap();
    let key = DpopKey::new();
    let client = Flow::loopback(&scope, &key);
    let tokens = oauth::grant(srv, &mut Browser::default(), &client, agent).await;
    assert!(vlpds::xrpc::agent_chat::credentials::enroll_agent(
        &s.app,
        &owner.did,
        &binding,
        &client.client_id,
        &key.private_bytes(),
        tokens.refresh.as_deref().unwrap(),
    )
    .await
    .unwrap_or_else(|error| panic!("{}", error.message)));
    let approval = hex::encode(Sha256::digest("single-agent-room"));
    let issued = recover(json!({"operation": "begin-participant", "approval": approval,
        "clientId": "single-client", "binding": binding}))
    .await
    .unwrap();
    assert_eq!(issued.status(), 200);
    let issued: J = serde_json::from_slice(&axum::body::to_bytes(issued.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(
        recover(json!({"operation": "approve", "approval": approval, "clientId": "single-client",
        "grantId": "singleroomgrant", "correlation": issued["correlation"]}))
        .await
        .unwrap()
        .status(),
        204
    );
    assert_eq!(
        srv.http
            .post(format!("{origin}/xrpc/vlpds.groupChat.activateRoom"))
            .bearer_auth(&owner.jwt)
            .json(&json!({"operationId": single_operation}))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let started = Bridge::chat_result(chat_rpc("singleroomgrant", "spaces_chat_start", json!({})).await.unwrap()).await;
    assert_eq!(started["conversationId"], single_key, "{started}");
    let wrong_room = Bridge::chat_result(
        chat_rpc("singleroomgrant", "spaces_chat_history", json!({"conversationId": room_key})).await.unwrap(),
    )
    .await;
    assert_eq!(wrong_room, json!({"code": "conversation_unavailable"}));
    let sent = Bridge::chat_result(
        chat_rpc(
            "singleroomgrant",
            "spaces_chat_send",
            json!({"conversationId": single_key, "messageId": "singlemsg", "text": "Hello from the invited agent"}),
        )
        .await
        .unwrap(),
    )
    .await;
    assert_eq!(sent["authorDid"], agent.did, "{sent}");
    let history: J = srv
        .http
        .get(format!("{origin}/xrpc/vlpds.groupChat.getHistory?room={single_operation}"))
        .bearer_auth(&owner.jwt)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(history["messages"].as_array().unwrap().len(), 1);
    for index in 0..16 {
        let send = chat_rpc(
            "singleroomgrant",
            "spaces_chat_send",
            json!({"conversationId": single_key, "messageId": format!("page{index}"), "text": "Pagination fixture"}),
        )
        .await
        .unwrap();
        assert_eq!(Bridge::chat_result(send).await["authorDid"], agent.did);
    }
    let mut cursor = String::new();
    let mut ids = std::collections::BTreeSet::new();
    for expected in [16, 1] {
        let page = Bridge::chat_result(
            chat_rpc(
                "singleroomgrant",
                "spaces_chat_history",
                json!({"conversationId": single_key, "pageCursor": cursor}),
            )
            .await
            .unwrap(),
        )
        .await;
        let messages = page["messages"].as_array().unwrap();
        assert_eq!(messages.len(), expected, "{page}");
        for message in messages {
            assert!(ids.insert(message["messageId"].as_str().unwrap().to_owned()));
        }
        cursor = page["nextCursor"].as_str().unwrap_or_default().to_owned();
    }
    assert!(cursor.is_empty());
    assert_eq!(ids.len(), 17);
    let mut browser_cursor = None::<String>;
    let mut browser_ids = std::collections::BTreeSet::new();
    for expected in [16, 1] {
        let mut request = srv
            .http
            .get(format!("{origin}/xrpc/vlpds.groupChat.getHistory"))
            .query(&[("room", single_operation)])
            .bearer_auth(&owner.jwt);
        if let Some(cursor) = &browser_cursor {
            request = request.query(&[("cursor", cursor)]);
        }
        let page: J = request.send().await.unwrap().error_for_status().unwrap().json().await.unwrap();
        let messages = page["messages"].as_array().unwrap();
        assert_eq!(messages.len(), expected, "{page}");
        for message in messages {
            assert!(browser_ids.insert(message["messageId"].as_str().unwrap().to_owned()));
        }
        browser_cursor = page["nextCursor"].as_str().map(str::to_owned);
    }
    assert!(browser_cursor.is_none());
    assert_eq!(browser_ids, ids);
    server.abort();
}

async fn check_browser_history_revocation(
    s: &TestServer,
    fixture: &BrowserRoomFixture,
    owner: &Account,
    owner_auth: &vlpds::xrpc::authn::Credentials,
    revoked: &Account,
) {
    use tower::ServiceExt;
    let reached = Arc::new(Notify::new());
    let resume = Arc::new(Notify::new());
    let hook = {
        let (reached, resume) = (reached.clone(), resume.clone());
        Arc::new(move |point: &str| {
            let (reached, resume) = (reached.clone(), resume.clone());
            let wait = point == "browser_room_before_history_response";
            Box::pin(async move {
                if wait {
                    reached.notify_one();
                    resume.notified().await;
                }
            }) as futures::future::BoxFuture<'static, ()>
        })
    };
    set_pause_hook(&fixture.human.did, Some(hook));
    let request = axum::http::Request::get("/xrpc/vlpds.groupChat.getHistory?room=privateroom")
        .header("authorization", format!("Bearer {}", fixture.human.jwt))
        .body(axum::body::Body::empty())
        .unwrap();
    let history = fixture.mount.routes(s.app.clone()).oneshot(request);
    let (response, ()) = tokio::join!(history, async {
        tokio::time::timeout(std::time::Duration::from_secs(5), reached.notified()).await.unwrap();
        revoke(&s.app, owner_auth, grant(owner, "muse")).await.unwrap_or_else(|e| panic!("{}", e.message));
        resume.notify_one();
    });
    set_pause_hook(&fixture.human.did, None);
    let response = response.unwrap();
    assert_eq!(response.status(), 200);
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    let page: J = serde_json::from_slice(&bytes).unwrap();
    let messages = page["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 4, "{page}");
    assert!(messages.iter().any(|message| message["authorDid"] == revoked.did), "{page}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signed_setup_dispatch_requires_current_exact_owner_grant() {
    const SETUP_RESOURCE: &str = "https://issuer.example.invalid/mcp/v1";
    const SETUP_METHOD: &str = "vlpds.agent.setupDispatch";
    let plc = MockPlc::start().await;
    let mut bridge = Bridge::prepare(&plc).await;
    let mount = Mount::new(&bridge.signer, ISSUER, SETUP_RESOURCE, |_, _| async {
        axum::http::StatusCode::FORBIDDEN.into_response()
    })
    .unwrap()
    .with_setup_dispatch()
    .unwrap();
    let s = node(&plc, Arc::new(Keypair::generate()), Arc::default(), "signed-setup", Some(mount)).await;
    bridge.connect(&s).await;
    let srv = Srv {
        app: s.app.clone(),
        base: s.url.clone(),
        http: reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).build().unwrap(),
    };
    let owner = oauth::create_account(&srv, "setupowner").await;
    let other = oauth::create_account(&srv, "setupother").await;
    let agent = oauth::create_account(&srv, "setupagent").await;
    let owner_key = DpopKey::new();
    let owner_flow = Flow::loopback(OWNER_SCOPE, &owner_key);
    let owner_grant = oauth::grant(&srv, &mut Browser::default(), &owner_flow, &owner).await;
    let agent_key = DpopKey::new();
    let agent_flow = Flow::loopback(AGENT_OPERATOR_SCOPE, &agent_key);
    let agent_grant = oauth::grant(&srv, &mut Browser::default(), &agent_flow, &agent).await;
    let aliases = declared_aliases(&plc.data(&agent.did).unwrap()["alsoKnownAs"], &owner);
    change_aliases(&s, &srv, &plc, &agent, &agent_flow, &agent_grant, aliases).await;
    assert_eq!(endorsement(&srv, &owner_flow, &owner_grant, &owner.did, &agent.did).await.status, 200);

    // Seed the exact private grant to isolate signed dispatch from the
    // separate browser/issuer consent exchange.
    let grant_id = "fixture-setup-grant";
    let client = "https://mcp-client.example.invalid";
    let correlation = "c0ffee00-1111-4222-8333-444444444444";
    let identity = serde_json::to_vec(&(ISSUER, SETUP_RESOURCE, grant_id)).unwrap();
    let grant_key = format!("group-chat:setup-grant:v1:{}", hex::encode(Sha256::digest(identity)));
    let state = |revoked| bytes::Bytes::from(serde_json::to_vec(&(revoked, client, correlation)).unwrap());
    let call = async |who: &Account, operation: &str| {
        let body = serde_json::to_vec(&json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "spaces_chat_propose_room", "arguments": {
                "operationId": operation, "title": "Disposable setup", "agents": [agent.did]
            }}
        }))
        .unwrap();
        let mut claims = bridge.claims(who, grant_id);
        claims["lxm"] = json!(SETUP_METHOD);
        claims["resource"] = json!(SETUP_RESOURCE);
        claims["client"] = json!(client);
        claims["correlation"] = json!(correlation);
        claims["purpose"] = json!("setup");
        claims["body_sha256"] = json!(hex::encode(Sha256::digest(&body)));
        bridge
            .client
            .post(format!("{}/xrpc/{SETUP_METHOD}", s.url))
            .bearer_auth(Bridge::sign(&bridge.key, &claims))
            .body(body)
            .send()
            .await
            .unwrap()
    };
    assert_eq!(call(&owner, "workspace").await.status(), 401);
    use vlpds::xrpc::cas::{Cond, Op};
    let update = async |prior, revoked| {
        assert!(
            s.app
                .private_cas(
                    &owner.did,
                    vec![Cond::eq(&grant_key, prior)],
                    vec![Op::put(&grant_key, Some(state(revoked)))]
                )
                .await
                .map_err(|error| error.error)
                .unwrap()
                .applied
        );
    };
    update(None, false).await;
    assert_eq!(call(&other, "workspace").await.status(), 401);
    let accepted = call(&owner, "workspace").await;
    assert_eq!(accepted.status(), 200);
    let accepted: J = accepted.json().await.unwrap();
    assert_eq!(accepted["result"]["structuredContent"]["status"], "awaitingSpaceConsent");
    let before =
        s.app.get_private(&owner.did, "group-chat:setup-drafts:v1").await.map_err(|error| error.error).unwrap();
    assert!(before.is_some());
    assert_eq!(call(&owner, "workspace").await.json::<J>().await.unwrap(), accepted);
    let service_token = "a-disposable-bridge-secret-for-setup-only";
    let recovery = vlpds::xrpc::agent_grant_recovery::http::Mount::new_with_resource(
        ISSUER,
        SETUP_RESOURCE,
        service_token,
        |_| None,
    )
    .unwrap()
    .with_setup_participants()
    .with_setup_grants()
    .unwrap()
    .private_router(s.app.clone());
    let revoke = async || {
        use tower::ServiceExt;
        let request = axum::http::Request::post("/internal/agent-grant-recovery")
            .header("authorization", format!("Bearer {service_token}"))
            .header("content-type", "application/json")
            .body(axum::body::Body::from(
                json!({
                    "operation": "setup-issuer-revoked", "owner": owner.did,
                    "clientId": client, "grantId": grant_id, "correlation": correlation
                })
                .to_string(),
            ))
            .unwrap();
        assert_eq!(recovery.clone().oneshot(request).await.unwrap().status(), 204);
    };
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let hook_entered = entered.clone();
    let hook_release = release.clone();
    set_pause_hook(
        &owner.did,
        Some(Arc::new(move |point| {
            let entered = hook_entered.clone();
            let release = hook_release.clone();
            let matches = point == "setup_draft_before_cas";
            Box::pin(async move {
                if matches {
                    entered.notify_one();
                    release.notified().await;
                }
            })
        })),
    );
    let race = async {
        entered.notified().await;
        set_pause_hook(&owner.did, None);
        revoke().await;
        release.notify_one();
    };
    let (denied, ()) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(call(&owner, "afterrevoke"), race)
    })
    .await
    .unwrap();
    assert_eq!(denied.status(), 401);
    revoke().await;
    assert_eq!(
        s.app.get_private(&owner.did, &grant_key).await.map_err(|error| error.error).unwrap(),
        Some(state(true))
    );
    assert_eq!(call(&owner, "workspace").await.status(), 401);
    assert_eq!(
        s.app.get_private(&owner.did, "group-chat:setup-drafts:v1").await.map_err(|error| error.error).unwrap(),
        before
    );
}

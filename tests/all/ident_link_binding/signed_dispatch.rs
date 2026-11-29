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
            assert_eq!(started, history);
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
            assert!(receipts.iter().all(|sent| messages
                .iter()
                .any(|record| { record["authorDid"] == sent["authorDid"] && record["cid"] == sent["cid"] })));
        }
        if let Some(fixture) = &browser {
            check_browser_rooms(s, fixture, [muse, duet]).await;
            for id in ["muse", "duet"] {
                let page = Self::chat_result(self.chat_call(owner, id, HISTORY, history.clone()).await).await;
                let rows = page["messages"].as_array().unwrap();
                assert_eq!(rows.len(), 3, "{page}");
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
            revoke(&s.app, &owner_auth, grant(owner, "muse")).await.unwrap_or_else(|e| panic!("{}", e.message));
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
        assert!(messages.iter().all(|record| record["authorDid"] != muse.did));
        assert_eq!(messages.len(), if with_browser { 3 } else { 2 });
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
            "issuer": ISSUER, "resource": RESOURCE, "owner": owner.did, "grant": id,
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

struct BrowserRoomFixture {
    mount: vlpds::xrpc::agent_chat::browser_rooms::Mount,
    human: Account,
    outsider: Account,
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
    let mount = Mount::new(ISSUER, RESOURCE, transport, vec![room]).unwrap();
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

    BrowserRoomFixture { mount, human, outsider }
}

async fn check_browser_rooms(s: &TestServer, fixture: &BrowserRoomFixture, agents: [&Account; 2]) {
    use tokio::io::AsyncWriteExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let router = vlpds::server::public_router(&s.app).merge(fixture.mount.routes(s.app.clone()));
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let mut child = tokio::process::Command::new("node")
        .arg("ui/scripts/test-group-chat.mjs")
        .arg(origin)
        .stdin(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let input = json!({"human":fixture.human.handle,"outsider":fixture.outsider.handle,"password":oauth::PASSWORD,
        "authors":[agents[0].did,agents[1].did,fixture.human.did]});
    child.stdin.take().unwrap().write_all(input.to_string().as_bytes()).await.unwrap();
    let status = tokio::time::timeout(std::time::Duration::from_secs(45), child.wait()).await.unwrap().unwrap();
    assert!(status.success());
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
    assert_eq!(messages.len(), 2, "{page}");
    assert!(messages.iter().all(|message| message["authorDid"] != revoked.did), "{page}");
}

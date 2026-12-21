// Synthetic approved session, real issuer rotation and HTTP handlers.
// No browser, sockets, external issuer, disk token cache or live membership.
use super::*;
use crate::{
    oauth::{
        jose::{self, tests::proof},
        util::{derive_secret, form_encode_component as enc},
    },
    state,
};
use axum::{
    body::{to_bytes, Body},
    extract::ConnectInfo,
    http::Request,
};
use p256::{ecdsa::SigningKey, elliptic_curve::Generate};
use serde_json::{json, Value};
use tower::ServiceExt;

const BASE: &str = "https://pds.example";
const IP: &str = "192.0.2.1";
const MOVED: &str = "192.0.2.2";
struct Client {
    router: Router,
    nonce: String,
    sk: SigningKey,
    client: String,
}
impl Client {
    async fn send(&self, path: &str, token: Option<&str>, body: Option<String>, ip: &str) -> (StatusCode, Value) {
        let method = if body.is_some() { "POST" } else { "GET" };
        let target = format!("{BASE}{}", path.split('?').next().unwrap());
        let mut req = Request::builder()
            .uri(path)
            .method(method)
            .extension(ConnectInfo(format!("{ip}:1234").parse::<std::net::SocketAddr>().unwrap()))
            .header("dpop", proof(&self.sk, method, &target, Some(&self.nonce), token))
            .header(
                "content-type",
                if path.starts_with("/oauth/") { "application/x-www-form-urlencoded" } else { "application/json" },
            );
        if let Some(t) = token {
            req = req.header("authorization", format!("DPoP {t}"))
        }
        let res = self.router.clone().oneshot(req.body(Body::from(body.unwrap_or_default())).unwrap()).await.unwrap();
        let status = res.status();
        let bytes = to_bytes(res.into_body(), 65536).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }
    async fn refresh(&self, t: &str, ip: &str) -> (StatusCode, Value) {
        self.send(
            "/oauth/token",
            None,
            Some(format!("grant_type=refresh_token&client_id={}&refresh_token={}", enc(&self.client), enc(t))),
            ip,
        )
        .await
    }
    async fn call(&self, t: &str, ip: &str) -> (StatusCode, Value) {
        self.send(
            "/mcp",
            Some(t),
            Some(
                json!({"jsonrpc":"2.0","method":"tools/call","id":1,"params":{"name":"list_vaults","arguments":{}}})
                    .to_string(),
            ),
            ip,
        )
        .await
    }
}

async fn seed(app: &App, g: &Gate, key: &SigningKey, card: bool) -> String {
    let jkt = jose::jwk_thumbprint(&jose::key_to_jwk(key.verifying_key())).unwrap();
    let now = now_secs();
    let scope = if card { g.scope() } else { "atproto".into() };
    let mut s = Session {
        id: random_id("ses-", 16),
        did: g.agent.clone(),
        client_id: if card { g.client.clone() } else { "http://localhost".into() },
        client_auth: crate::oauth::client::ClientAuth::None,
        dpop_jkt: jkt.clone(),
        scope: scope.clone(),
        token_scope: scope,
        created_at: now,
        updated_at: now,
        expires_at: now + 900,
        token_id: random_id("tok-", 16),
        refresh_gen: 0,
        refresh_salt: random_id("", 16),
        device_id: None,
        request_id: Some("req-trial".into()),
        auth_cred: None,
        space_collections: None,
        created_ip: Some(IP.into()),
        ip: Some(IP.into()),
    };
    if card {
        let a = Approval { terms: g.terms(&jkt, now + TTL), sid: random_id(PREFIX, 16), request: None, issued: false };
        g.replace(app, None, &a).await.unwrap();
        par(app, &g.client, &g.scope(), &jkt, "req-trial").await.unwrap();
        bind(app, &mut s).await.unwrap();
    }
    let row = Op::put(store::session_key(&s.id), Some(serde_json::to_vec(&s).unwrap().into()));
    assert!(app.private_cas(&s.did, vec![], vec![row]).await.ok().unwrap().applied);
    store::refresh_token(&derive_secret(&app.config.jwt_secret, "refresh-token"), &s)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grant_closure() {
    exercise(false, false).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signed_withdrawal_with_corrupt_session() {
    exercise(false, true).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn approval_closure() {
    exercise(true, false).await;
}

async fn exercise(withdraw_approval: bool, corrupt: bool) {
    let (tx, mut alerts) = tokio::sync::mpsc::channel(32);
    let mut g = Gate {
        agent: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa".into(),
        owner: "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb".into(),
        client: String::new(),
        skey: "one".into(),
        audit_key: [9; 32],
        private_alert: tx,
    };
    g.client =
        format!("http://localhost?scope={}&redirect_uri={}", enc(&g.scope()), enc("http://127.0.0.1:10485/callback"));
    let g = Arc::new(g);
    let app = crate::server::build(crate::server::Config {
        vault_gate: Some(g.clone()),
        mailer: Some(crate::mail::stopped_mailer()),
        public_url: BASE.into(),
        dev_mode: false,
        rate_limits_enabled: false,
        spaces: true,
        mcp_read_did: Some(g.agent.clone()),
        ..Default::default()
    })
    .await
    .unwrap();
    assert!(startup::start(&app, tokio::sync::mpsc::channel(1).1).await.is_err());
    for did in [&g.owner, &g.agent] {
        let (wrapped_signing_key, signing_pubkey) =
            app.secrets.wrap_signing_key(did, &Arc::new(vlatproto::crypto::Keypair::generate())).await.unwrap();
        let acct = state::Account {
            email: Some("owner@example.test".into()),
            email_confirmed: true,
            wrapped_signing_key,
            signing_pubkey,
            did: did.clone(),
            handle: format!("{}.example", &did[8..]),
            ..Default::default()
        };
        app.partition(did)
            .ok()
            .unwrap()
            .db
            .put(state::account_key(did), serde_json::to_vec(&acct).unwrap())
            .await
            .unwrap();
    }
    let db = &app.partition(&g.owner).ok().unwrap().db;
    let sid = state::space_id(&g.uri());
    db.put(
        state::space_key(&g.owner, &sid),
        crate::space::rows::SpaceRow::defaults(&g.uri(), "2026-01-01T00:00:00Z").encode(),
    )
    .await
    .unwrap();
    db.put(
        state::space_member_key(&g.owner, &sid, &g.agent),
        crate::space::rows::MemberRow { read: true, write: false }.encode(),
    )
    .await
    .unwrap();
    let client = Client {
        router: crate::xrpc::router(app.clone()),
        nonce: jose::DpopNonces::new(&app.config.jwt_secret).next(),
        sk: SigningKey::generate(),
        client: g.client.clone(),
    };
    let control = Client {
        router: client.router.clone(),
        nonce: client.nonce.clone(),
        sk: SigningKey::generate(),
        client: "http://localhost".into(),
    };
    let unrelated = seed(&app, &g, &control.sk, false).await;
    // A broad ordinary grant is independently valid. It disqualifies this
    // fixture for the trial, even if the approved card can later be closed.
    use crate::oauth::scopes::{ScopeSet, SpaceAccess, SpaceTarget};
    let target = SpaceTarget { space_type: "ink.fieldnotes.vault", authority: &g.owner, skey: &g.skey };
    let reaches = |scope: &str| ScopeSet::new(scope).allows_space(&target, SpaceAccess::Read);
    let existing = store::list_sessions(&app, &g.agent).await.unwrap();
    assert_eq!(existing.len(), 1);
    assert!(!existing.iter().any(|s| reaches(&s.scope)));
    for broad in [crate::oauth::client::FIRST_PARTY_SCOPE, "atproto space:*?authority=*&action=read"] {
        assert!(reaches(broad));
    }
    let initial = seed(&app, &g, &client.sk, true).await;
    let trial_sid = store::parse_refresh_token(&initial).unwrap().session_id;
    let (status, tokens) = client.refresh(&initial, MOVED).await;
    assert_eq!(status, 200, "refresh {:?}", tokens["error"]);
    assert_eq!(tokens["expires_in"], 900);
    let event = alerts.try_recv().unwrap();
    assert!(matches!(event, Alert::NetworkChanged));
    let before = DROPPED.get();
    assert!(!startup::deliver(&app, event, 1).await);
    assert!(DROPPED.get() > before); // Closed mail queue. The authorized read still succeeds.
    let access = tokens["access_token"].as_str().unwrap();
    let refresh = tokens["refresh_token"].as_str().unwrap();
    let (status, body) = client.call(access, MOVED).await;
    assert_eq!(status, 200, "read {:?}", body["error"]);
    assert!(body["result"]["content"][0]["text"].as_str().unwrap().contains("vaults"));
    // Access and refresh share one budget. The changed network never denies the read.
    assert!(alerts.try_recv().is_err());
    let now = now_secs();
    let (a, b) = tokio::join!(claim_network(&app, &g, "session-two", now), claim_network(&app, &g, "session-two", now));
    assert!(matches!((a, b), (Some(true), Some(false)) | (Some(false), Some(true))));
    assert_eq!(claim_network(&app, &g, "session-two", now + 3599).await, Some(false));
    assert_eq!(claim_network(&app, &g, "session-two", now + 3600).await, Some(true));
    let fresh = Client {
        router: client.router.clone(),
        nonce: client.nonce.clone(),
        sk: SigningKey::generate(),
        client: g.client.clone(),
    };
    assert_eq!(fresh.call(access, IP).await.0, 401);
    assert_eq!(fresh.refresh(refresh, IP).await.0, 400);
    assert!(alerts.try_recv().is_err());
    for op in ["getRecord", "listRecords", "listRepoOps", "getRepo", "getDelegationToken"] {
        let path = format!("/xrpc/com.atproto.space.{op}?space={}&repo={}", enc(&g.uri()), enc(&g.owner));
        let (status, body) = client.send(&path, Some(access), None, IP).await;
        assert_eq!(status, 401, "{op} {:?}", body["error"]);
        assert_eq!(body["error"], "invalid_token");
    }
    assert!(matches!(alerts.try_recv(), Ok(Alert::Denied)));
    let payload = json!({"space":g.uri(),"credentialKey":crate::space::mac::did_key(&p256::PublicKey::from(client.sk.verifying_key())),"delegationToken":access});
    let (status, body) =
        client.send("/xrpc/com.atproto.space.authorizeSpaceSync", Some(access), Some(payload.to_string()), IP).await;
    assert_eq!(status, 400);
    assert_eq!(body["error"], "InvalidDelegationToken");
    assert!(body.get("credential").is_none());
    if corrupt {
        let key = store::session_key(&trial_sid);
        assert!(
            app.private_cas(&g.agent, vec![], vec![Op::put(&key, Some(Bytes::from_static(b"broken")))])
                .await
                .ok()
                .unwrap()
                .applied
        );
        // A different client cannot withdraw with the signed token.
        let wrong = format!("client_id={}&token={}", enc(&control.client), enc(access));
        assert_eq!(control.send("/oauth/revoke", None, Some(wrong), IP).await.0, 200);
        assert!(app.get_private(&g.agent, &key).await.ok().unwrap().is_some());
    }
    if withdraw_approval {
        withdraw(&app, &g, &client.router).await;
    } else {
        assert_eq!(
            client
                .send(
                    "/oauth/revoke",
                    None,
                    Some(format!("client_id={}&token={}", enc(&client.client), enc(access))),
                    IP
                )
                .await
                .0,
            200
        );
    }
    if corrupt {
        assert!(app.get_private(&g.agent, &store::session_key(&trial_sid)).await.ok().unwrap().is_none());
    }
    // Repeated close notifications for the same operation must be idempotent.
    let expected = if withdraw_approval { "approval_revoked" } else { "grant_revoked" };
    let before = app.get_private(&g.agent, AUDIT).await.ok().unwrap().unwrap();
    closed(&app, &g.agent, &trial_sid, expected).await;
    assert_eq!(app.get_private(&g.agent, AUDIT).await.ok().unwrap().unwrap(), before);
    assert_eq!(client.call(access, IP).await.0, 401);
    let (status, err) = client.refresh(refresh, IP).await;
    assert_eq!(status, 400);
    assert_eq!(err["error"], "invalid_grant");
    assert_eq!(control.refresh(&unrelated, IP).await.0, 200);
    let bytes = app.get_private(&g.agent, AUDIT).await.ok().unwrap().unwrap();
    let rows: Vec<Entry> = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(rows.iter().filter(|r| r.allowed).count(), 1);
    assert_eq!(rows[0].operation, "list_vaults");

    let mut buckets = std::collections::HashSet::new();
    assert!(rows.iter().all(|r| r.reference == rows[0].reference));
    assert_eq!(rows.iter().filter(|r| r.operation == expected).count(), 1);
    assert!(rows[1..]
        .iter()
        .all(|r| !r.allowed && (r.operation == expected || (r.operation == "other" && buckets.insert(r.at / 60)))));
    assert!(!buckets.is_empty());
}

async fn withdraw(app: &App, g: &Gate, router: &Router) {
    use crate::xrpc::server;
    let (token, _) =
        server::create_session_tokens(app, &g.owner, None, false, None, None, None).await.map_err(|e| e.error).unwrap();
    let device = store::Device {
        id: "dev-example".into(),
        accounts: vec![store::DeviceAccount {
            did: g.owner.clone(),
            authenticated_at: now_secs(),
            auth_epoch: server::auth_epoch(app, &g.owner).await.map_err(|e| e.error).unwrap(),
            auth_cred: None,
            app_handoff_until: 0,
        }],
        ..Default::default()
    };
    store::put_device(app, &device).await.unwrap();
    let post = |body: &Value, site: &str, cookie: &str| {
        router.clone().oneshot(
            Request::post("/account/vault-read")
                .header("authorization", format!("Bearer {token}"))
                .header("cookie", cookie)
                .header("origin", BASE)
                .header("sec-fetch-site", site)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
    };
    let a: Approval = serde_json::from_slice(&app.get_private(&g.agent, KEY).await.ok().unwrap().unwrap()).unwrap();
    let mut body = json!({"action":"review","jkt":a.terms.jkt,"expires":a.terms.expires});
    let cookie = "vlpds-device=dev-example";
    assert_eq!(post(&body, "same-origin", "").await.unwrap().status(), 403);
    assert_eq!(post(&body, "cross-site", cookie).await.unwrap().status(), 403);
    let review = post(&body, "same-origin", cookie).await.unwrap();
    assert_eq!(review.status(), 200);
    let data: Value = serde_json::from_slice(&to_bytes(review.into_body(), 4096).await.unwrap()).unwrap();
    let current = json!({"action":"review-current","jkt":"","expires":0});
    let r = post(&current, "same-origin", cookie).await.unwrap();
    let shown: Value = serde_json::from_slice(&to_bytes(r.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(shown, data);
    body["action"] = json!("revoke");
    assert_eq!(post(&body, "same-origin", cookie).await.unwrap().status(), 403);
    body["csrf"] = data["csrf"].clone();
    assert_eq!(post(&body, "same-origin", cookie).await.unwrap().status(), 204);
    assert_eq!(post(&body, "same-origin", cookie).await.unwrap().status(), 403);
}

#[tokio::test]
async fn attended_counter_is_admin_only() {
    use base64::Engine;
    let (tx, _rx) = tokio::sync::mpsc::channel(1);
    let gate = Arc::new(Gate {
        agent: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa".into(),
        owner: "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb".into(),
        skey: "one".into(),
        client: "http://localhost".into(),
        audit_key: [1; 32],
        private_alert: tx,
    });
    let app = crate::server::build(crate::server::Config {
        vault_gate: Some(gate.clone()),
        mcp_read_did: Some(gate.agent.clone()),
        spaces: true,
        dev_mode: false,
        public_url: BASE.into(),
        ..Default::default()
    })
    .await
    .unwrap();
    let router = crate::xrpc::router(app.clone());
    let get = |admin: bool| {
        let mut req = Request::get("/xrpc/vlpds.admin.getNodeMetrics");
        if admin {
            let encoded = base64::engine::general_purpose::STANDARD.encode(format!("admin:{}", app.admin_token));
            req = req.header("authorization", format!("Basic {encoded}"));
        }
        router.clone().oneshot(req.body(Body::empty()).unwrap())
    };
    assert!(!get(false).await.unwrap().status().is_success());
    let sample = || async {
        let res = get(true).await.unwrap();
        assert_eq!(res.status(), 200);
        let data: Value = serde_json::from_slice(&to_bytes(res.into_body(), 1 << 20).await.unwrap()).unwrap();
        data["nodes"][0].clone()
    };
    let first = sample().await;
    dropped();
    let next = sample().await;
    assert!(first["vaultBoot"].as_str().is_some_and(|s| s.len() == 22));
    assert_eq!(first["vaultBoot"], next["vaultBoot"]);
    assert!(next["vaultAlertsDroppedTotal"].as_u64().unwrap() > first["vaultAlertsDroppedTotal"].as_u64().unwrap());
}

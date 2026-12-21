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
        let a = Approval {
            membership: g.membership(app).await.unwrap(),
            terms: g.terms(&jkt, now + TTL),
            sid: random_id(PREFIX, 16),
            request: None,
            issued: false,
        };
        g.register(app, &a).await.unwrap();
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
        allowed: vec!["did:plc:aaaaaaaaaaaaaaaaaaaaaaaa".into()].into(),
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
    prepare(&app, &g).await;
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
    assert!(matches!(event.1, Alert::NetworkChanged));
    let before = DROPPED.get();
    assert!(!startup::deliver(&app, &g.owner, event.1, 1).await);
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
    assert!(matches!(alerts.try_recv(), Ok((_, Alert::Denied))));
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
    let before = app.get_private(&g.agent, &g.audit()).await.ok().unwrap().unwrap();
    closed(&app, &g.agent, &trial_sid, expected).await;
    assert_eq!(app.get_private(&g.agent, &g.audit()).await.ok().unwrap().unwrap(), before);
    assert_eq!(client.call(access, IP).await.0, 401);
    let (status, err) = client.refresh(refresh, IP).await;
    assert_eq!(status, 400);
    assert_eq!(err["error"], "invalid_grant");
    assert_eq!(control.refresh(&unrelated, IP).await.0, 200);
    let bytes = app.get_private(&g.agent, &g.audit()).await.ok().unwrap().unwrap();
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
    let a: Approval =
        serde_json::from_slice(&app.get_private(&g.agent, &g.slot()).await.ok().unwrap().unwrap()).unwrap();
    let other = g.pair(&g.agent, &g.owner, "broken", &g.client).unwrap();
    let mut bad: Approval =
        serde_json::from_slice(&app.get_private(&g.agent, &g.slot()).await.ok().unwrap().unwrap()).unwrap();
    bad.terms.jkt = b64u([71; 32]);
    other.register(app, &bad).await.unwrap();
    app.private_cas(&other.agent, vec![], vec![Op::put(other.slot(), Some(Bytes::from_static(b"bad")))])
        .await
        .ok()
        .unwrap();
    let list = post(&json!({"action":"list"}), "same-origin", "vlpds-device=dev-example").await.unwrap();
    let rows: Value = serde_json::from_slice(&to_bytes(list.into_body(), 65536).await.unwrap()).unwrap();
    assert_eq!(rows["incomplete"], true);
    assert_eq!(rows["pairs"].as_array().unwrap().len(), 1);
    let mut body =
        json!({"action":"review-current","agent":g.agent,"skey":g.skey,"version":rows["pairs"][0]["version"]});
    let cookie = "vlpds-device=dev-example";
    assert_eq!(post(&body, "same-origin", "").await.unwrap().status(), 403);
    assert_eq!(post(&body, "cross-site", cookie).await.unwrap().status(), 403);
    let review = post(&body, "same-origin", cookie).await.unwrap();
    assert_eq!(review.status(), 200);
    let data: Value = serde_json::from_slice(&to_bytes(review.into_body(), 4096).await.unwrap()).unwrap();
    let current = body.clone();
    let r = post(&current, "same-origin", cookie).await.unwrap();
    let shown: Value = serde_json::from_slice(&to_bytes(r.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(shown, data);
    body["action"] = json!("revoke");
    body["pages"] = json!(a.terms.pages);
    body["client"] = json!(g.client);
    body["expires"] = json!(a.terms.expires);
    body["jkt"] = json!(a.terms.jkt);
    assert_eq!(post(&body, "same-origin", cookie).await.unwrap().status(), 403);
    body["csrf"] = data["csrf"].clone();
    assert_eq!(post(&body, "same-origin", cookie).await.unwrap().status(), 204);
    assert_eq!(post(&body, "same-origin", cookie).await.unwrap().status(), 403);
}

pub(super) async fn prepare(app: &Arc<App>, g: &Gate) {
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
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_pairs_and_public() {
    let (tx, mut rx) = tokio::sync::mpsc::channel(64);
    let root = Arc::new(Gate {
        allowed: vec!["did:plc:eeeeeeeeeeeeeeeeeeeeeeee".into(), "did:plc:ffffffffffffffffffffffff".into()].into(),
        agent: String::new(),
        owner: String::new(),
        skey: String::new(),
        client: String::new(),
        audit_key: [7; 32],
        private_alert: tx,
    });
    let a = "did:plc:eeeeeeeeeeeeeeeeeeeeeeee";
    let b = "did:plc:ffffffffffffffffffffffff";
    let owner = "did:plc:gggggggggggggggggggggggg";
    let pair = |did: &str, k: &str, port: u16| {
        let mut g = root.pair(did, owner, k, "").unwrap();
        g.client = format!(
            "http://localhost?scope={}&redirect_uri={}",
            enc(&g.scope()),
            enc(&format!("http://127.0.0.1:{port}/callback"))
        );
        g
    };
    for port in [1023, 1024, 49151, 49152] {
        let g = pair(a, "x", port);
        assert_eq!(crate::oauth::client::vault_loopback(&g.client, &g.scope()), (1024..49152).contains(&port));
    }
    let ax = pair(a, "x", 18110);
    let ay = pair(a, "y", 18110);
    let bx = pair(b, "x", 18111);
    let app = crate::server::build(crate::server::Config {
        vault_gate: Some(root.clone()),
        public_url: BASE.into(),
        dev_mode: false,
        rate_limits_enabled: false,
        spaces: true,
        mcp_read_did: Some(b.into()),
        ..Default::default()
    })
    .await
    .unwrap();
    for g in [&ax, &ay, &bx] {
        prepare(&app, g).await;
    }
    let client = |id: &str| Client {
        router: crate::xrpc::router(app.clone()),
        nonce: jose::DpopNonces::new(&app.config.jwt_secret).next(),
        sk: SigningKey::generate(),
        client: id.into(),
    };
    let x = client(&ax.client);
    let y = client(&ay.client);
    let z = client(&bx.client);
    let public = client("http://localhost");
    let (t1, t2, t3, t4) = tokio::join!(
        seed(&app, &ax, &x.sk, true),
        seed(&app, &ay, &y.sk, true),
        seed(&app, &bx, &z.sk, true),
        seed(&app, &bx, &public.sk, false)
    );
    let sid = store::parse_refresh_token(&t1).unwrap().session_id;
    withdrawal_audit_failure(&app, a, &sid).await;
    assert!(matches!(rx.try_recv(),Ok((recipient,Alert::AuditFailure)) if recipient==owner));
    let (r1, r2, r3, r4) =
        tokio::join!(x.refresh(&t1, IP), y.refresh(&t2, IP), z.refresh(&t3, IP), public.refresh(&t4, IP));
    for r in [&r1, &r2, &r3, &r4] {
        assert_eq!(r.0, 200);
    }
    let tokens = [&r1, &r2, &r3, &r4].map(|r| r.1["access_token"].as_str().unwrap());
    let public_list = || {
        public.send(
            "/mcp",
            Some(tokens[3]),
            Some(json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}).to_string()),
            IP,
        )
    };
    let (one, two, three, ordinary) =
        tokio::join!(x.call(tokens[0], IP), y.call(tokens[1], IP), z.call(tokens[2], IP), public_list());
    for ((status, body), key) in [(one, "x"), (two, "y"), (three, "x")] {
        assert_eq!(status, 200);
        let v: Value = serde_json::from_str(body["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(v["vaults"][0]["skey"], key);
        assert_eq!(v["vaults"].as_array().unwrap().len(), 1);
    }
    assert_eq!(ordinary.1["result"]["tools"][0]["name"], "get_record");
    assert_eq!(ordinary.1["result"]["tools"].as_array().unwrap().len(), 1);
    assert!(public.call(tokens[3], IP).await.1["result"]["content"][0]["text"].is_null());
    assert_ne!(z.call(tokens[0], IP).await.0, 200);
    let slot = app.get_private(a, &ax.slot()).await.ok().unwrap().unwrap();
    let paused = Arc::new(tokio::sync::Barrier::new(3));
    let resume = Arc::new(tokio::sync::Barrier::new(3));
    let (p, q) = (paused.clone(), resume.clone());
    crate::xrpc::cas::set_pause_hook(
        a,
        Some(Arc::new(move |point| {
            let (p, q) = (p.clone(), q.clone());
            let hit = matches!(point, "oauth_refresh" | "vault_release");
            Box::pin(async move {
                if hit {
                    p.wait().await;
                    q.wait().await;
                }
            })
        })),
    );
    let withdraw = async {
        paused.wait().await;
        assert!(revoke(&app, &ax, Some(slot.clone())).await);
        assert!(!revoke(&app, &ax, Some(slot)).await);
        resume.wait().await;
    };
    // Hold both a refresh before its write and an admitted read just before
    // release. Neither may succeed once withdrawal has committed.
    let (rotated, read, ()) = tokio::time::timeout(std::time::Duration::from_secs(15), async {
        tokio::join!(x.refresh(r1.1["refresh_token"].as_str().unwrap(), IP), x.call(tokens[0], IP), withdraw)
    })
    .await
    .expect("read and refresh must reach the withdrawal barrier");
    assert_eq!(read.1["result"]["isError"], true);
    assert_eq!(read.1["result"]["content"][0]["text"], "Read unavailable.");
    crate::xrpc::cas::set_pause_hook(a, None);
    assert_eq!(rotated.1["error"], "invalid_grant");
    assert_ne!(x.call(tokens[0], IP).await.0, 200);
    for (cl, t) in [(&y, tokens[1]), (&z, tokens[2])] {
        assert_eq!(cl.call(t, IP).await.0, 200)
    }
    let db = &app.partition(owner).ok().unwrap().db;
    db.put(
        state::space_member_key(owner, &state::space_id(&bx.uri()), "did:plc:oooooooooooooooooooooooo"),
        crate::space::rows::MemberRow { read: true, write: false }.encode(),
    )
    .await
    .unwrap();
    assert_ne!(z.call(tokens[2], IP).await.0, 200);
    assert_eq!(y.call(tokens[1], IP).await.0, 200);
    // Identical membership bytes after rejoin do not resurrect the old grant.
    let db = &app.partition(owner).ok().unwrap().db;
    db.put(state::vault_membership_key(owner, &state::space_id(&ay.uri()), a), Bytes::from_static(b"changed"))
        .await
        .unwrap();
    assert_ne!(y.call(tokens[1], IP).await.0, 200);
    assert_ne!(z.call(tokens[2], IP).await.0, 200);
    assert_eq!(public_list().await.0, 200);
    // The directory survives withdrawal, including on an inactive pair.
    let audit = |g: &Gate| g.audit();
    for g in [&ax, &ay, &bx] {
        let expired = Entry { at: 1, allowed: true, reference: "old".into(), operation: "list_pages".into() };
        app.private_cas(
            &g.agent,
            vec![],
            vec![Op::put(audit(g), Some(serde_json::to_vec(&[expired]).unwrap().into()))],
        )
        .await
        .ok()
        .unwrap();
    }
    root.purge_pairs(&app).await;
    for g in [&ax, &ay, &bx] {
        let bytes = app.get_private(&g.agent, &g.audit()).await.ok().unwrap().unwrap();
        assert_eq!(&bytes[..], b"[]");
    }
}

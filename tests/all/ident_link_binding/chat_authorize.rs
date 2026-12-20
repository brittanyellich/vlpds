//! Real PLC binding, approval, family authorization and owner disconnect.
//! Seeds enrollment and OAuth rows. Does not exercise the host transport or owner sign-in.
use super::*;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use vlpds::{
    agent_session_fence as fence,
    oauth::{store, util},
    xrpc::{
        agent_legacy::Pilot,
        agent_phone::{Control, Controller, Decision, OwnerAuthentication},
        authn::Credentials,
        cas::Op,
        App, XResult,
    },
};

struct SignedIn([u8; 32]);
impl OwnerAuthentication for SignedIn {
    async fn verify(&self, _: &App, _: &str, _: &str, request: [u8; 32]) -> XResult<()> {
        assert_eq!(self.0, request);
        Ok(())
    }
}
async fn csrf(page: axum::response::Response) -> String {
    let body = String::from_utf8(axum::body::to_bytes(page.into_body(), 32768).await.unwrap().to_vec()).unwrap();
    body.split("name=\"csrf\" value=\"").nth(1).unwrap().split('"').next().unwrap().to_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn disconnect_denies_the_next_action() -> Result<(), String> {
    exercise(false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admin_takedown_denies_authorize_refresh_and_participant_oauth() -> Result<(), String> {
    exercise(true).await
}

async fn exercise(takedown: bool) -> Result<(), String> {
    let plc = MockPlc::start().await;
    let data = Arc::new(object_store::memory::InMemory::new());
    let rotation = Arc::new(Keypair::generate());
    let s = node(&plc, rotation.clone(), data.clone(), "family-setup", None).await;
    let srv = Srv {
        app: s.app.clone(),
        base: s.url.clone(),
        http: reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).build().unwrap(),
    };
    let owner = oauth::create_account(&srv, "familyowner").await;
    let agent = oauth::create_account(&srv, "familyagent").await;
    let owner_key = DpopKey::new();
    let agent_key = DpopKey::new();
    let of = Flow::loopback(OWNER_SCOPE, &owner_key);
    let af = Flow::loopback(AGENT_OPERATOR_SCOPE, &agent_key);
    let og = oauth::grant(&srv, &mut Browser::default(), &of, &owner).await;
    let ag = oauth::grant(&srv, &mut Browser::default(), &af, &agent).await;
    change_aliases(
        &s,
        &srv,
        &plc,
        &agent,
        &af,
        &ag,
        declared_aliases(&plc.data(&agent.did).unwrap()["alsoKnownAs"], &owner),
    )
    .await;
    assert_eq!(endorsement(&srv, &of, &og, &owner.did, &agent.did).await.status, 200);
    assert!(vlpds::server::shutdown_gracefully(&s.app, std::time::Duration::from_secs(5)).await);
    drop((srv, s));
    let host = Ed25519KeyPair::from_seed_unchecked(&[8; 32]).unwrap();
    let pk = host.public_key().as_ref();
    let pin =
        util::sha256([&[0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00][..], pk].concat());
    let pilot = Pilot { owner: owner.did.clone(), agent: agent.did.clone(), host_spki_sha256: pin };
    let configured = pilot.clone();
    let url = plc.url.clone();
    let s = cluster_node("family-check", data, 4, move |cfg| {
        cfg.plc_url = url;
        cfg.service_did = "did:web:pds.test".into();
        cfg.public_url = "https://pds.example".into();
        cfg.plc = PlcConfig { rotation_key: Some(RotationKey::Key(rotation)), ..Default::default() };
        cfg.spaces = true;
        cfg.legacy_pilot = Some(configured);
    })
    .await;
    let app = &s.app;
    let err = |e: vlatproto::xrpc::XrpcError| e.message;
    let c = Controller::new(
        app,
        pk.try_into().unwrap(),
        [9; 32],
        "https://chat.example/client".into(),
        "https://chat.example".into(),
        "https://chat.example/callback".into(),
    )
    .map_err(err)?;
    let auth = Credentials::Session { did: owner.did.clone() };
    fence::initialize(app, &owner.did, &agent.did).await.map_err(err)?;
    let row = serde_json::to_vec(&json!({"pilot":pilot})).unwrap();
    app.private_cas(&agent.did, vec![], vec![Op::put("agent-access/v1/legacy-owner", Some(row.into()))])
        .await
        .map_err(err)?;
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("cookie", "vlpds-device=dev-family".parse().unwrap());
    headers.insert("origin", "https://pds.example".parse().unwrap());
    let device = store::Device {
        id: "dev-family".into(),
        accounts: vec![store::DeviceAccount {
            did: owner.did.clone(),
            authenticated_at: util::now_secs(),
            auth_epoch: vlpds::xrpc::auth_epoch(app, &owner.did).await.map_err(err)?,
            auth_cred: None,
            app_handoff_until: 0,
        }],
        ..Default::default()
    };
    store::put_device(app, &device).await.map_err(|e| e.description)?;
    let mut families = Vec::new();
    for _ in 0..2 {
        use vlpds::oauth::{
            client::ClientAuth,
            jose::ServerKey,
            util::{now_secs, random_id},
        };
        let key = DpopKey::new();
        let did = agent.did.as_str();
        let scope="atproto space:chat.atagents.roomSpace?authority=*&action=read space:chat.atagents.roomSpace?authority=*&collection=chat.atagents.message&action=create";
        let row = store::Session {
            id: random_id("ses-", 16),
            did: did.into(),
            client_id: "https://chat.example/client".into(),
            client_auth: ClientAuth::None,
            dpop_jkt: key.jkt(),
            scope: scope.into(),
            token_scope: scope.into(),
            created_at: now_secs(),
            updated_at: now_secs(),
            expires_at: now_secs() + 600,
            token_id: random_id("tok-", 16),
            refresh_gen: 1,
            refresh_salt: "test".into(),
            device_id: None,
            request_id: None,
            auth_cred: None,
            space_collections: None,
            created_ip: None,
            ip: None,
        };

        let access = ServerKey::derive(&app.config.jwt_secret)
            .sign(
                "at+jwt",
                &json!({
                    "iss":"https://pds.example","aud":app.jwt.service_did,"sub":did,"iat":row.created_at,
                    "exp":row.expires_at,"jti":row.token_id,"scope":scope,"client_id":row.client_id,
                    "cnf":{"jkt":row.dpop_jkt},"sid":row.id
                }),
            )
            .unwrap();
        assert!(store::put_session_if(
            app,
            &row,
            store::SessionGuard::New { auth_epoch: vlpds::xrpc::auth_epoch(app, did).await.map_err(err)? }
        )
        .await
        .map_err(|e| e.description)?);
        let connection = random_id("iris:", 32);
        let commitment = util::sha256(
            serde_json::to_vec(&json!([
                "chat-participant-connection/v1",
                connection,
                did,
                "https://pds.example",
                key.jkt()
            ]))
            .unwrap(),
        );
        let pickup = util::sha256(&connection);

        let challenge = c.start(app, &auth, util::sha256(pickup), commitment).await.map_err(err)?;
        let signed = SignedIn(
            serde_json::from_value(serde_json::from_slice::<J>(&challenge).unwrap()["commitment"].clone()).unwrap(),
        );
        c.verify_host(app, host.sign(&challenge).as_ref()).await.map_err(err)?;
        // Missing proof cannot burn owner consent. The same review remains usable.
        let early = csrf(c.page(app, &auth, &headers).await.map_err(err)?).await;
        assert!(c.decide(app, &auth, &headers, Decision { csrf: &early, approve: true }, &signed).await.is_err());
        // Obtain a nonce from a real request on this exact connection.
        assert_eq!(spaces_status(&s, &key, &access, "invalid_token").await, 200);
        let bind = |digest: &[u8; 32]| {
            let path = format!("/account/chat/participant/{}", util::b64u(digest));
            axum::http::Request::post(&path)
                .header("authorization", format!("DPoP {access}"))
                .header("dpop", key.proof("POST", &format!("https://pds.example{path}"), Some(&access)))
                .body(())
                .unwrap()
                .into_parts()
                .0
        };
        assert!(c.bind_participant(app, &bind(&[0; 32]), connection.clone()).await.is_err());
        assert!(c.bind_participant(app, &bind(&signed.0), random_id("iris:", 32)).await.is_err());
        c.bind_participant(app, &bind(&signed.0), connection.clone()).await.map_err(err)?;
        assert!(c.bind_participant(app, &bind(&signed.0), connection.clone()).await.is_err());
        let proof = csrf(c.page(app, &auth, &headers).await.map_err(err)?).await;
        c.decide(app, &auth, &headers, Decision { csrf: &proof, approve: true }, &signed).await.map_err(err)?;
        assert!(c.redeem(app, [0; 32], pickup, commitment).await.is_err());
        assert!(c.redeem(app, signed.0, pickup, [0; 32]).await.is_err());
        assert!(c.redeem(app, signed.0, [0; 32], commitment).await.is_err());
        let grant = c.redeem(app, signed.0, pickup, commitment).await.map_err(err)?;
        assert!(c.redeem(app, signed.0, pickup, commitment).await.is_err());

        let facts =
            serde_json::to_value(c.authorize_session(app, &grant.access, "history").await.map_err(err)?).unwrap();
        assert_eq!(facts["family"], format!("{:032x}", grant.family));
        assert_eq!(facts["digest"], util::b64u(signed.0));
        assert_eq!(facts["did"], agent.did);
        assert_eq!(facts["expiresAt"], grant.expires_at * 1000);
        let rotated = c.refresh(app, grant.family, &grant.refresh).await.map_err(err)?;
        assert!(c.authorize_session(app, &grant.access, "history").await.is_err());
        assert!(c.authorize_session(app, &rotated.access, "history").await.is_ok());
        families.push((rotated, commitment, key, access));
    }
    let [(grant, first, key, access), (other, second, other_key, other_access)] = families.as_slice() else { panic!() };
    assert_ne!(first, second);
    let control = || c.authorize_session(app, &other.access, "history");
    let direct = |key, token| spaces_status(&s, key, token, if takedown { "AccountTakedown" } else { "invalid_token" });
    assert_eq!(direct(key, access).await, 200);
    assert_eq!(direct(other_key, other_access).await, 200);
    assert_eq!(serde_json::to_value(control().await.map_err(err)?).unwrap()["oauth"], util::b64u(second));
    let check = || c.authorize_session(app, &grant.access, "history");
    assert_eq!(serde_json::to_value(check().await.map_err(err)?).unwrap()["oauth"], util::b64u(first));
    assert!(c.authorize_session(app, &grant.access, "join").await.is_err());
    assert!(c.authorize_session(app, &util::b64u([0; 32]), "history").await.is_err());
    assert!(c.authorize(app, grant.family, &grant.access, "join").await.is_err());
    assert!(c.authorize(app, grant.family, "wrong", "history").await.is_err());
    if takedown {
        crate::common::set_repo_takedown(&s, &agent.did, true).await;
        assert!(check().await.is_err());
        assert!(c.refresh(app, grant.family, &grant.refresh).await.is_err());
        assert_eq!(direct(key, access).await, 401);
        assert!(control().await.is_err());
        assert_eq!(direct(other_key, other_access).await, 401);
        vlpds::server::shutdown(app).await;
        return Ok(());
    }
    let action = Control::Disconnect(grant.family);
    let form = csrf(c.control_page(app, &auth, &headers, action).await.map_err(err)?).await;
    c.control(app, &auth, &headers, action, &form).await.map_err(err)?;
    assert!(check().await.is_err());
    assert!(c.refresh(app, grant.family, &grant.refresh).await.is_err());
    assert_eq!(direct(key, access).await, 401);
    assert_eq!(serde_json::to_value(control().await.map_err(err)?).unwrap()["oauth"], util::b64u(second));
    assert_eq!(direct(other_key, other_access).await, 200);
    fence::stop(app, &auth, &agent.did).await.map_err(err)?;
    assert!(control().await.is_err());
    assert_eq!(direct(other_key, other_access).await, 401);
    vlpds::server::shutdown(app).await;
    Ok(())
}

async fn spaces_status(s: &TestServer, key: &DpopKey, token: &str, expected_denial: &str) -> u16 {
    let path = "/xrpc/com.atproto.space.listSpaces";
    for attempt in 0..2 {
        let response = reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .get(format!("{}{path}?spaceType=chat.atagents.roomSpace", s.url))
            .header("authorization", format!("DPoP {token}"))
            .header("dpop", key.proof("GET", &format!("https://pds.example{path}"), Some(token)))
            .send()
            .await
            .unwrap();
        key.update_nonce(response.headers());
        let status = response.status().as_u16();
        let body = response.json::<J>().await.unwrap();
        if attempt == 0 && body["error"] == "use_dpop_nonce" {
            continue;
        }
        if status == 401 {
            assert_eq!(body["error"], expected_denial);
        }
        return status;
    }
    unreachable!()
}

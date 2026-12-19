//! Real PLC binding, approval, family authorization and owner disconnect.
//! Seed enrollment and stand in only for the fresh owner password prompt.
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
    let pickup = [3; 32];
    let commitment = [4; 32];
    let challenge = c.start(app, &auth, util::sha256(pickup), commitment).await.map_err(err)?;
    let signed = SignedIn(
        serde_json::from_value(serde_json::from_slice::<J>(&challenge).unwrap()["commitment"].clone()).unwrap(),
    );
    c.verify_host(app, host.sign(&challenge).as_ref()).await.map_err(err)?;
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
    let proof = csrf(c.page(app, &auth, &headers).await.map_err(err)?).await;
    c.decide(app, &auth, &headers, Decision { csrf: &proof, approve: true }, &signed).await.map_err(err)?;
    let grant = c.redeem(app, &device.id, pickup, commitment).await.map_err(err)?;
    let check = || c.authorize(app, grant.family, &grant.access, "history");
    check().await.map_err(err)?;
    assert!(c.authorize(app, grant.family, &grant.access, "join").await.is_err());
    assert!(c.authorize(app, grant.family, "wrong", "history").await.is_err());
    let action = Control::Disconnect(grant.family);
    let form = csrf(c.control_page(app, &auth, &headers, action).await.map_err(err)?).await;
    c.control(app, &auth, &headers, action, &form).await.map_err(err)?;
    assert!(check().await.is_err());
    assert!(c.refresh(app, grant.family, &grant.refresh).await.is_err());
    vlpds::server::shutdown(app).await;
    Ok(())
}

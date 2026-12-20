//! One short-lived rendezvous per pilot. Restart loses the request, never
//! the durable host replay fence. Passwords exist only in the last POST.
use super::*;
use crate::xrpc::authn::Auth;
use axum::{extract::rejection::FormRejection, response::IntoResponse, routing::get, Form};
use ring::signature::{UnparsedPublicKey, ED25519};
use std::time::{Duration, Instant};

struct Slot {
    pending: agent_legacy::PendingEnrollment,
    opened: Instant,
    csrf: String,
    signature: Option<[u8; 64]>,
}

#[derive(Clone)]
pub(in crate::xrpc::agent_phone) struct Enrollment {
    key: [u8; 32],
    slot: Arc<tokio::sync::Mutex<Option<Slot>>>,
}
impl Enrollment {
    pub(in crate::xrpc::agent_phone) fn new(key: [u8; 32]) -> Self {
        Self { key, slot: Default::default() }
    }
    pub(super) fn account(self, c: Arc<Controller>) -> Router<Arc<App>> {
        Router::new()
            .route("/account/chat/enrollment", get(intent).post(decision))
            .layer(DefaultBodyLimit::max(8192))
            .layer(Extension(c))
            .layer(Extension(self))
    }
    pub(super) fn private(self) -> Router<Arc<App>> {
        Router::new()
            .route("/private/chat/enrollment/challenge", post(challenge))
            .route("/private/chat/enrollment/prove", post(prove))
            .layer(Extension(self))
    }
}
impl Slot {
    fn valid(&self) -> bool {
        self.opened.elapsed() < Duration::from_secs(300)
    }
}

async fn device(app: &App, c: &Controller, owner: &Credentials, headers: &HeaderMap, fresh: bool) -> XResult<String> {
    if active_owner(app, owner).await? != c.pilot.owner || app.config.legacy_pilot.as_ref() != Some(&c.pilot) {
        return Err(deny());
    }
    let id = oauth::device_cookie_id(headers).ok_or_else(deny)?;
    let device = store::get_device(app, &id).await.map_err(|_| deny())?.ok_or_else(deny)?;
    let mut matches = device.accounts.iter().filter(|a| a.did == c.pilot.owner);
    let authenticated = matches.next().ok_or_else(deny)?.authenticated_at;
    let age = crate::oauth::util::now_secs().checked_sub(authenticated).ok_or_else(deny)?;
    if matches.next().is_some() || age < 0 || (fresh && age >= 300) {
        return Err(deny());
    }
    if device.id != id || !oauth::device_accounts(app, &device).await.iter().any(|(did, _)| did == &c.pilot.owner) {
        return Err(deny());
    }
    Ok(id)
}
fn begin_csrf(app: &App, c: &Controller, id: &str) -> XResult<String> {
    Ok(oauth::device_csrf(app, id, &format!("legacy-begin:{}", hex::encode(Sha256::digest(encode(&c.pilot)?)))))
}
fn complete_csrf(app: &App, id: &str, pending: &agent_legacy::PendingEnrollment) -> String {
    oauth::device_csrf(app, id, &format!("legacy-confirm:{}", hex::encode(Sha256::digest(pending.challenge()))))
}

async fn intent(
    State(app): State<Arc<App>>,
    Extension(c): Extension<Arc<Controller>>,
    Auth(owner): Auth,
    headers: HeaderMap,
) -> XResult<Response> {
    let id = device(&app, &c, &owner, &headers, true).await?;
    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({"pilot":c.pilot,"csrf":begin_csrf(&app,&c,&id)?})),
    )
        .into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Submit {
    csrf: String,
    decision: String,
    password: Option<String>,
    factor: Option<String>,
}
async fn decision(
    State(app): State<Arc<App>>,
    Extension(c): Extension<Arc<Controller>>,
    Extension(e): Extension<Enrollment>,
    Auth(owner): Auth,
    headers: HeaderMap,
    body: Result<Form<Submit>, FormRejection>,
) -> XResult<Response> {
    if headers.get(header::ORIGIN).and_then(|x| x.to_str().ok()) != Some(c.issuer.as_str())
        || headers.get("sec-fetch-site").is_some_and(|x| x != "same-origin")
    {
        return Err(deny());
    }
    let Form(f) = body.map_err(|_| deny())?;
    let id = device(&app, &c, &owner, &headers, f.decision == "begin").await?;
    let no_store = [(header::CACHE_CONTROL, "no-store")];
    let mut slot = e.slot.try_lock().map_err(|_| deny())?;
    match f.decision.as_str() {
        "begin" if f.csrf == begin_csrf(&app, &c, &id)? && f.password.is_none() && f.factor.is_none() => {
            if slot.as_ref().is_some_and(Slot::valid) {
                return Err(deny());
            }
            let opened = Instant::now();
            let spki = crate::xrpc::agent_host_proof::spki(&e.key);
            let pending = agent_legacy::begin(&app, &owner, &c.pilot, &spki).await?;
            let csrf = complete_csrf(&app, &id, &pending);
            *slot = Some(Slot { pending, opened, csrf: csrf.clone(), signature: None });
            Ok((no_store, Json(serde_json::json!({"csrf":csrf}))).into_response())
        }
        "ready" if f.password.is_none() && f.factor.is_none() => {
            let current = slot
                .as_ref()
                .filter(|s| s.valid() && s.csrf == f.csrf && s.csrf == complete_csrf(&app, &id, &s.pending))
                .ok_or_else(deny)?;
            let status = if current.signature.is_some() { StatusCode::NO_CONTENT } else { StatusCode::ACCEPTED };
            Ok((status, no_store).into_response())
        }
        "confirm" => {
            let current = slot
                .as_ref()
                .filter(|s| s.valid() && s.csrf == f.csrf && s.csrf == complete_csrf(&app, &id, &s.pending))
                .ok_or_else(deny)?;
            let signature = current.signature.ok_or_else(deny)?;
            let password = f.password.filter(|p| !p.is_empty()).ok_or_else(deny)?;
            let pending = slot.take().ok_or_else(deny)?.pending;
            drop(slot);
            agent_legacy::enroll(
                &app,
                &owner,
                pending,
                &signature,
                &password,
                f.factor.as_deref().filter(|s| !s.is_empty()),
            )
            .await
            .map_err(|_| deny())?;
            Ok((StatusCode::NO_CONTENT, no_store).into_response())
        }
        _ => Err(deny()),
    }
}

async fn challenge(Extension(e): Extension<Enrollment>) -> XResult<Response> {
    let slot = e.slot.try_lock().map_err(|_| deny())?;
    let s = slot.as_ref().filter(|s| s.valid() && s.signature.is_none()).ok_or_else(deny)?;
    Ok((
        [(header::CACHE_CONTROL, "no-store"), (header::CONTENT_TYPE, "application/json")],
        s.pending.challenge().to_vec(),
    )
        .into_response())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Signed {
    signature: String,
}
async fn prove(Extension(e): Extension<Enrollment>, Json(body): Json<Signed>) -> XResult<StatusCode> {
    let mut slot = e.slot.try_lock().map_err(|_| deny())?;
    let s = slot.as_mut().filter(|s| s.valid() && s.signature.is_none()).ok_or_else(deny)?;
    let signature = bytes::<64>(&body.signature)?;
    UnparsedPublicKey::new(&ED25519, e.key).verify(s.pending.challenge(), &signature).map_err(|_| deny())?;
    s.signature = Some(signature);
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_mounted_fixture::common::TestServer;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use tower::ServiceExt;

    #[tokio::test]
    async fn owner_device_and_one_host_proof_precede_the_agent_password() -> Result<(), String> {
        let err = |e: XrpcError| e.message;
        let host = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let key = host.public_key().as_ref().try_into().unwrap();
        let pilot = Pilot {
            owner: "did:web:principal.example".into(),
            agent: "did:web:subject.example".into(),
            host_spki_sha256: Sha256::digest(crate::xrpc::agent_host_proof::spki(&key)).into(),
        };
        let srv = TestServer::spawn_lone(|cfg| {
            cfg.public_url = "https://pds.example".into();
            cfg.legacy_pilot = Some(pilot.clone());
            cfg.rate_limits_enabled = true;
        })
        .await;
        let app = &srv.app;
        for did in [&pilot.owner, &pilot.agent] {
            let account = crate::state::Account {
                did: did.clone(),
                handle: did[8..].into(),
                password_hash: crate::state::hash_password("synthetic").await,
                ..Default::default()
            };
            app.partition(did)
                .map_err(err)?
                .db
                .put(crate::state::account_key(did), serde_json::to_vec(&account).unwrap())
                .await
                .unwrap();
        }
        let c = Arc::new(
            Controller::new(
                app,
                key,
                [9; 32],
                "https://chat.example/client".into(),
                "https://chat.example".into(),
                "https://chat.example/callback".into(),
            )
            .map_err(err)?,
        );
        let e = Enrollment::new(key);
        let account = e.clone().account(c.clone()).with_state(app.clone());
        let (token, _) =
            server::create_session_tokens(app, &pilot.owner, None, false, None, None, None).await.map_err(err)?;
        let device = store::Device {
            id: "dev-example".into(),
            accounts: vec![store::DeviceAccount {
                did: pilot.owner.clone(),
                authenticated_at: crate::oauth::util::now_secs(),
                auth_epoch: server::auth_epoch(app, &pilot.owner).await.map_err(err)?,
                auth_cred: None,
                app_handoff_until: 0,
            }],
            ..Default::default()
        };
        store::put_device(app, &device).await.map_err(|e| e.description)?;
        let call = |body: String, origin: &str| {
            let req = axum::http::Request::post("/account/chat/enrollment")
                .header("authorization", format!("Bearer {token}"))
                .header("cookie", "vlpds-device=dev-example")
                .header("origin", origin)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(axum::body::Body::from(body))
                .unwrap();
            account.clone().oneshot(req)
        };
        let begin = format!("decision=begin&csrf={}", begin_csrf(app, &c, "dev-example").map_err(err)?);
        assert!(!call(begin.clone(), "https://foreign.example").await.unwrap().status().is_success());
        for age in [300, 3600, -3600] {
            let mut stale = device.clone();
            stale.accounts[0].authenticated_at = crate::oauth::util::now_secs() - age;
            store::put_device(app, &stale).await.map_err(|e| e.description)?;
            assert!(!call(begin.clone(), &c.issuer).await.unwrap().status().is_success());
            assert!(e.slot.lock().await.is_none());
        }
        store::put_device(app, &device).await.map_err(|e| e.description)?;
        let response = call(begin.clone(), &c.issuer).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let result: serde_json::Value =
            serde_json::from_slice(&axum::body::to_bytes(response.into_body(), 1024).await.unwrap()).unwrap();
        assert_eq!(result.as_object().unwrap().len(), 1);
        let ready = format!("decision=ready&csrf={}", result["csrf"].as_str().unwrap());
        assert_eq!(call(ready.clone(), &c.issuer).await.unwrap().status(), StatusCode::ACCEPTED);
        let confirm = format!(
            "decision=confirm&csrf={}&password=SYNTH-password&factor=SYNTH-factor",
            result["csrf"].as_str().unwrap()
        );
        assert!(!call(begin, &c.issuer).await.unwrap().status().is_success());
        assert!(!call(confirm.clone(), &c.issuer).await.unwrap().status().is_success());
        let challenge =
            axum::body::to_bytes(challenge(Extension(e.clone())).await.map_err(err)?.into_body(), 4096).await.unwrap();
        let sign = |sig: &[u8]| prove(Extension(e.clone()), Json(Signed { signature: B64.encode(sig) }));
        assert!(sign(&[0; 64]).await.is_err());
        let sig = host.sign(&challenge);
        assert_eq!(sign(sig.as_ref()).await.map_err(err)?, StatusCode::NO_CONTENT);
        assert!(sign(sig.as_ref()).await.is_err());
        assert_eq!(call(ready, &c.issuer).await.unwrap().status(), StatusCode::NO_CONTENT);
        assert!(!call("decision=confirm&csrf=bad&password=wrong".into(), &c.issuer)
            .await
            .unwrap()
            .status()
            .is_success());
        assert!(e.slot.lock().await.is_some());
        crate::ratelimit::test_request(crate::agent_trace::checked(
            &[
                "SYNTH-password",
                "SYNTH-factor",
                "decision=confirm",
                &token,
                "dev-example",
                result["csrf"].as_str().unwrap(),
                &B64.encode(sig.as_ref()),
                &B64.encode(&challenge),
            ],
            async {
                assert!(!call(format!("{confirm}&decision=begin"), &c.issuer).await.unwrap().status().is_success());
                assert!(e.slot.lock().await.is_some());
                assert!(!call(confirm.clone(), &c.issuer).await.unwrap().status().is_success());
                assert!(e.slot.lock().await.is_none());
                assert!(!call(confirm, &c.issuer).await.unwrap().status().is_success());
            },
        ))
        .await;
        assert!(app.get_private(&pilot.agent, agent_legacy::KEY).await.map_err(err)?.is_none());
        crate::server::shutdown(app).await;
        Ok(())
    }
}

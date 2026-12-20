//! Owner revocation stays available without the optional Chat listener.
use super::{agent_provisioning::active_owner, authn::Auth, oauth, App};
use crate::{agent_session_fence as fence, oauth::store};
use axum::{
    extract::{rejection::JsonRejection, DefaultBodyLimit, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use serde::Deserialize;
use std::sync::Arc;

pub(super) fn routes() -> Router<Arc<App>> {
    Router::new().route("/account/agent-stop", post(handle)).layer(DefaultBodyLimit::max(2048))
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "lowercase", deny_unknown_fields)]
enum Request {
    Review { agent: String },
    Stop { agent: String, csrf: String },
}

async fn handle(
    State(app): State<Arc<App>>,
    Auth(auth): Auth,
    headers: HeaderMap,
    body: Result<Json<Request>, JsonRejection>,
) -> Response {
    let cache = [(header::CACHE_CONTROL, "private, no-store")];
    let deny = || (StatusCode::FORBIDDEN, cache.clone()).into_response();
    if headers.get(header::ORIGIN).and_then(|h| h.to_str().ok()) != Some(app.config.public_url.trim_end_matches('/'))
        || headers.get("sec-fetch-site").is_some_and(|v| v != "same-origin")
    {
        return deny();
    }
    let Ok(Json(request)) = body else { return deny() };
    let agent = match &request {
        Request::Review { agent } | Request::Stop { agent, .. } => agent,
    };
    if !vlatproto::syntax::valid_did(agent) {
        return deny();
    }
    let Ok(owner) = active_owner(&app, &auth).await else { return deny() };
    let Some(id) = oauth::device_cookie_id(&headers) else { return deny() };
    let Ok(Some(device)) = store::get_device(&app, &id).await else { return deny() };
    if device.id != id || !oauth::device_accounts(&app, &device).await.iter().any(|(did, _)| did == &owner) {
        return deny();
    }
    let Ok(epoch) = fence::stop_incarnation(&app, agent, &owner).await else { return deny() };
    let csrf = oauth::device_csrf(&app, &id, &format!("account-stop:{owner}\0{agent}\0{}", hex::encode(epoch)));
    let Request::Stop { csrf: ref supplied, .. } = request else {
        return (cache, Json(serde_json::json!({"owner":owner,"agent":agent,"csrf":csrf}))).into_response();
    };
    if supplied != &csrf {
        return deny();
    }
    // Retry journal cleanup even if a previous request committed the fence.
    if fence::complete_stop(&app, &owner, agent, epoch).await.is_err() {
        return (StatusCode::SERVICE_UNAVAILABLE, cache).into_response();
    }
    (StatusCode::NO_CONTENT, cache).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{agent_mounted_fixture::common::TestServer, xrpc::server};
    use serde_json::json;

    #[tokio::test]
    async fn account_stop_without_chat_checks_owner_device_and_target() {
        let s = TestServer::spawn().await;
        let app = &s.app;
        assert!(app.config.legacy_pilot.is_none());
        let owner = s.create_account("principal").await;
        let agent = s.create_account("first").await;
        let other = s.create_account("second").await;
        for did in [&agent.did, &other.did] {
            fence::initialize(app, &owner.did, did).await.map_err(|e| e.message).unwrap();
        }
        let device = store::Device {
            id: "dev-example".into(),
            accounts: vec![store::DeviceAccount {
                did: owner.did.clone(),
                authenticated_at: crate::oauth::util::now_secs() - 600,
                auth_epoch: server::auth_epoch(app, &owner.did).await.map_err(|e| e.message).unwrap(),
                auth_cred: None,
                app_handoff_until: 0,
            }],
            ..Default::default()
        };
        store::put_device(app, &device).await.unwrap();
        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        let post = |token: &str, origin: &str, cookie: &str, data: serde_json::Value| {
            http.post(format!("{}/account/agent-stop", s.url))
                .bearer_auth(token)
                .header("origin", origin)
                .header("cookie", cookie)
                .json(&data)
                .send()
        };
        let cookie = "vlpds-device=dev-example";
        let review = json!({"action":"review","agent":agent.did});
        let foreign = s.create_account("foreign").await;
        fence::initialize(app, &other.did, &foreign.did).await.map_err(|e| e.message).unwrap();
        let foreign_review = json!({"action":"review","agent":foreign.did});
        assert_eq!(post(&owner.access, &s.url, cookie, foreign_review).await.unwrap().status(), StatusCode::FORBIDDEN);
        let mut stale = device.clone();
        stale.accounts[0].authenticated_at -= 8 * 86400;
        store::put_device(app, &stale).await.unwrap();
        assert_eq!(post(&owner.access, &s.url, cookie, review.clone()).await.unwrap().status(), StatusCode::FORBIDDEN);
        store::put_device(app, &device).await.unwrap();

        // Capture the serving future, not the HTTP client in another task.
        use tower::ServiceExt;
        let traced = |data: &serde_json::Value| {
            let req = axum::http::Request::post("/account/agent-stop")
                .header(header::AUTHORIZATION, format!("Bearer {}", owner.access))
                .header(header::ORIGIN, &s.url)
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(data.to_string()))
                .unwrap();
            routes().with_state(app.clone()).oneshot(req)
        };
        let capture = [&owner.access[..], "dev-example", &agent.did, &owner.did, "SYNTH-body"];
        let malformed = json!({"action":"review","agent":agent.did,"extra":"SYNTH-body"});
        let bad = crate::agent_trace::checked(&capture, traced(&malformed)).await.unwrap();
        assert_eq!(bad.status(), StatusCode::FORBIDDEN);
        let preview = crate::agent_trace::checked(&capture, traced(&review)).await.unwrap();
        assert_eq!(preview.status(), StatusCode::OK);
        assert_eq!(preview.headers()["cache-control"], "private, no-store");
        let view: serde_json::Value =
            serde_json::from_slice(&axum::body::to_bytes(preview.into_body(), 2048).await.unwrap()).unwrap();
        let stop = json!({"action":"stop","agent":agent.did,"csrf":view["csrf"]});
        for (token, origin, device, body) in [
            (&agent.access, s.url.as_str(), cookie, stop.clone()),
            (&owner.access, "https://other.example", cookie, stop.clone()),
            (&owner.access, &s.url, "", stop.clone()),
            (&owner.access, &s.url, cookie, json!({"action":"stop","agent":other.did,"csrf":view["csrf"]})),
            (&owner.access, &s.url, cookie, json!({"action":"stop","agent":agent.did,"csrf":"wrong"})),
        ] {
            assert_eq!(post(token, origin, device, body).await.unwrap().status(), StatusCode::FORBIDDEN);
        }
        assert!(fence::login_guard(app, &agent.did).await.is_ok());
        assert!(fence::complete_stop(app, &owner.did, &agent.did, [0; 32]).await.is_err());
        let mut prior = None;
        for attempt in 0..2 {
            let status = if attempt == 0 {
                crate::agent_trace::checked(
                    &[&owner.access, "dev-example", view["csrf"].as_str().unwrap()],
                    traced(&stop),
                )
                .await
                .unwrap()
                .status()
            } else {
                post(&owner.access, &s.url, cookie, stop.clone()).await.unwrap().status()
            };
            assert_eq!(status, StatusCode::NO_CONTENT);
            let epoch = server::auth_epoch(app, &agent.did).await.map_err(|e| e.message).unwrap();
            if let Some(previous) = prior.replace(epoch.clone()) {
                assert_eq!(epoch, previous);
            }
        }
        assert!(fence::login_guard(app, &agent.did).await.is_err());
        assert!(fence::login_guard(app, &other.did).await.is_ok());
        crate::server::shutdown(app).await;
    }
}

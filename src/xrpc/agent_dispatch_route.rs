//! Opt-in HTTP transport for a signed MCP dispatch consumer.

use super::agent_chat::{dispatch_scoped, ScopedSession, SessionScope};
use super::agent_dispatch::{resolve_mode, Binding, Grant};
use super::agent_dispatch_auth::{admit_request, Admission, Authority, MAX_BODY_BYTES, METHOD};
use super::App;
use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{header, HeaderMap, HeaderValue, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::post,
    Router,
};
use futures::future::BoxFuture;
use std::future::Future;
use std::sync::Arc;

type Handler = dyn Fn(Arc<App>, Admission, Bytes) -> BoxFuture<'static, Response> + Send + Sync;

#[derive(Clone)]
pub struct Mount {
    signer: String,
    issuer: String,
    resource: String,
    dispatch: Arc<Handler>,
    shared: bool,
    setup: bool,
}

impl Mount {
    /// Embed a trusted tool handler with preconfigured authority. The
    /// handler receives the approved binding and the exact signed bytes.
    pub fn new<F, Fut>(signer: &str, issuer: &str, resource: &str, dispatch: F) -> anyhow::Result<Self>
    where
        F: Fn(Binding, Bytes) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Response> + Send + 'static,
    {
        Self::with_admission(signer, issuer, resource, move |_, admission, body| dispatch(admission.binding, body))
    }

    fn with_admission<F, Fut>(signer: &str, issuer: &str, resource: &str, dispatch: F) -> anyhow::Result<Self>
    where
        F: Fn(Arc<App>, Admission, Bytes) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Response> + Send + 'static,
    {
        anyhow::ensure!(vlatproto::syntax::valid_did(signer), "Invalid MCP dispatch signer DID");
        for value in [issuer, resource] {
            let url = reqwest::Url::parse(value)?;
            anyhow::ensure!(
                url.scheme() == "https"
                    && url.host_str().is_some()
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.fragment().is_none()
                    && value.len() <= 2048
                    && !value.chars().any(char::is_control),
                "Invalid MCP dispatch authority URL"
            );
        }
        Ok(Self {
            signer: signer.into(),
            issuer: issuer.into(),
            resource: resource.into(),
            dispatch: Arc::new(move |app, admission, body| Box::pin(dispatch(app, admission, body))),
            shared: false,
            setup: false,
        })
    }

    /// Open a fresh server-owned chat session only after signed admission.
    /// The provider supplies scoped credentials for this binding from
    /// trusted server state, independently of the MCP request body.
    pub fn chat<S, F, Fut>(signer: &str, issuer: &str, resource: &str, open: F) -> anyhow::Result<Self>
    where
        S: ScopedSession + Send + 'static,
        F: Fn(SessionScope) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Option<S>> + Send + 'static,
    {
        let open = Arc::new(open);
        Self::with_admission(signer, issuer, resource, move |app, admission, body| {
            let open = open.clone();
            async move { dispatch_scoped(&app, &*open, admission, &body).await }
        })
    }

    /// Compose the hosted preview from one canonical HTTPS origin and a
    /// server-owned scoped session provider. The OAuth resource is always /mcp.
    pub fn preview_chat<S, F, Fut>(signer: &str, origin: &str, open: F) -> anyhow::Result<Self>
    where
        S: ScopedSession + Send + 'static,
        F: Fn(SessionScope) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Option<S>> + Send + 'static,
    {
        let url = reqwest::Url::parse(origin)?;
        anyhow::ensure!(
            url.scheme() == "https" && url.origin().ascii_serialization() == origin,
            "MCP preview requires a canonical HTTPS origin"
        );
        Self::chat(signer, origin, &format!("{origin}/mcp"), open)
    }

    pub fn preview_runtime(
        signer: &str,
        origin: &str,
        resource: &str,
        oauth: super::agent_chat::oauth_client::LoopbackOAuth,
    ) -> anyhow::Result<Self> {
        let url = reqwest::Url::parse(origin)?;
        anyhow::ensure!(
            url.scheme() == "https" && url.origin().ascii_serialization() == origin,
            "MCP preview requires a canonical HTTPS origin"
        );
        Self::with_admission(signer, origin, resource, move |app, admission, body| {
            let oauth = oauth.clone();
            async move {
                let open = |scope| super::agent_chat::runtime::Session::open_with(&app, scope, oauth.clone());
                dispatch_scoped(&app, &open, admission, &body).await
            }
        })
    }

    /// Local opt-in mount. The server pins the potential participant grants;
    /// current owner approvals and verified membership select the final set.
    pub fn shared_runtime(
        signer: &str,
        issuer: &str,
        resource: &str,
        oauth: super::agent_chat::oauth_client::LoopbackOAuth,
        participant_grants: Vec<String>,
    ) -> anyhow::Result<Self> {
        Self::shared_runtime_with_rooms(signer, issuer, resource, oauth, participant_grants, None)
    }

    pub fn shared_runtime_with_rooms(
        signer: &str,
        issuer: &str,
        resource: &str,
        oauth: super::agent_chat::oauth_client::LoopbackOAuth,
        mut participant_grants: Vec<String>,
        rooms: Option<super::agent_chat::browser_rooms::Mount>,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!((1..=16).contains(&participant_grants.len()), "Expected one to sixteen shared MCP grants");
        anyhow::ensure!(
            participant_grants.iter().all(|id| !id.is_empty() && id.len() <= 2048 && !id.chars().any(char::is_control)),
            "Invalid shared MCP grant ID"
        );
        participant_grants.sort_unstable();
        participant_grants.dedup();
        Self::shared_mount(signer, issuer, resource, oauth, Some(participant_grants), rooms)
    }

    pub fn shared_preview_runtime(
        signer: &str,
        issuer: &str,
        resource: &str,
        oauth: super::agent_chat::oauth_client::LoopbackOAuth,
    ) -> anyhow::Result<Self> {
        Self::shared_preview_runtime_with_rooms(signer, issuer, resource, oauth, None)
    }

    pub fn shared_preview_runtime_with_rooms(
        signer: &str,
        issuer: &str,
        resource: &str,
        oauth: super::agent_chat::oauth_client::LoopbackOAuth,
        rooms: Option<super::agent_chat::browser_rooms::Mount>,
    ) -> anyhow::Result<Self> {
        Self::shared_mount(signer, issuer, resource, oauth, None, rooms)
    }

    fn shared_mount(
        signer: &str,
        issuer: &str,
        resource: &str,
        oauth: super::agent_chat::oauth_client::LoopbackOAuth,
        participant_grants: Option<Vec<String>>,
        rooms: Option<super::agent_chat::browser_rooms::Mount>,
    ) -> anyhow::Result<Self> {
        let participant_grants = Arc::new(participant_grants);
        let mut mount = Self::with_admission(signer, issuer, resource, move |app, admission, body| {
            let (oauth, participant_grants, rooms) = (oauth.clone(), participant_grants.clone(), rooms.clone());
            async move {
                let grant = admission.grant();
                let mut dynamic;
                let grants = if let Some(pinned) = participant_grants.as_ref() {
                    pinned
                } else {
                    let Ok(ids) =
                        super::agent_grant_recovery::participant_grants(&app, grant, &admission.binding).await
                    else {
                        return StatusCode::SERVICE_UNAVAILABLE.into_response();
                    };
                    dynamic = ids;
                    dynamic.sort_unstable();
                    &dynamic
                };
                if grants.binary_search_by(|id| id.as_str().cmp(grant.id)).is_err() {
                    return StatusCode::FORBIDDEN.into_response();
                }
                let mut repos = vec![admission.binding.agent.clone()];
                for id in grants.iter().filter(|id| id.as_str() != grant.id) {
                    if let Some(peer) = resolve_mode(&app, Grant { id, ..grant }, true).await {
                        if peer.space == admission.binding.space {
                            repos.push(peer.agent);
                        }
                    }
                }
                let mut room_title = None;
                if let Some(rooms) = &rooms {
                    if let Some((title, history_repos)) =
                        rooms.admitted_room_history(&app, &admission.binding.space, grant, &repos).await
                    {
                        room_title = Some(title);
                        repos.extend(history_repos);
                    }
                } else if participant_grants.is_none() {
                    let Ok(prior) =
                        super::agent_grant_recovery::prior_participants(&app, grant, &admission.binding).await
                    else {
                        return StatusCode::SERVICE_UNAVAILABLE.into_response();
                    };
                    repos.extend(prior);
                }
                repos.sort_unstable();
                repos.dedup();
                let open = |scope| {
                    super::agent_chat::runtime::Session::open_shared(
                        &app,
                        scope,
                        oauth.clone(),
                        repos.clone(),
                        room_title.clone(),
                    )
                };
                dispatch_scoped(&app, &open, admission, &body).await
            }
        })?;
        mount.shared = true;
        Ok(mount)
    }

    pub fn with_setup_dispatch(mut self) -> anyhow::Result<Self> {
        anyhow::ensure!(
            super::agent_chat::setup_grant::supported(&self.issuer, &self.resource),
            "Setup dispatch requires the issuer's /mcp/v1 resource"
        );
        self.setup = true;
        Ok(self)
    }

    pub fn routes(&self, app: Arc<App>) -> Router {
        let mut router = Router::new().route(&format!("/xrpc/{METHOD}"), post(request));
        if self.setup {
            router = router.route("/xrpc/vlpds.agent.setupDispatch", post(setup_request));
        }
        let router = router.layer(DefaultBodyLimit::max(MAX_BODY_BYTES)).with_state((app.clone(), self.clone()));
        super::with_http_layers(router, &app)
    }
}

async fn request(State((app, mount)): State<(Arc<App>, Mount)>, uri: Uri, headers: HeaderMap, body: Bytes) -> Response {
    if uri.query().is_some() || headers.contains_key(header::ORIGIN) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let mut auth = headers.get_all(header::AUTHORIZATION).iter();
    let token = auth.next().and_then(|h| h.to_str().ok()).and_then(|h| h.strip_prefix("Bearer "));
    let Some(token) = token.filter(|_| auth.next().is_none()) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let authority = Authority { signer: &mount.signer, issuer: &mount.issuer, resource: &mount.resource };
    let Ok(admission) = admit_request(&app, &authority, token, &body, mount.shared).await else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let mut response = (mount.dispatch)(app, admission, body).await;
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

const SETUP_METHOD: &str = "vlpds.agent.setupDispatch";

#[derive(serde::Deserialize)]
struct SetupAssertion {
    iat: u64,
    exp: u64,
    nbf: Option<u64>,
    jti: String,
    issuer: String,
    resource: String,
    owner: String,
    grant: String,
    client: String,
    correlation: String,
    purpose: String,
    body_sha256: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SetupCall {
    jsonrpc: String,
    id: serde_json::Value,
    method: String,
    params: SetupParams,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SetupParams {
    name: String,
    arguments: super::agent_chat::browser_rooms::SetupInput,
}

async fn setup_request(
    State((app, mount)): State<(Arc<App>, Mount)>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let result = setup_call(&app, &mount, &uri, &headers, &body).await;
    let mut response = match result {
        Ok(value) => axum::Json(value).into_response(),
        Err(error) => error.into_response(),
    };
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn setup_call(
    app: &App,
    mount: &Mount,
    uri: &Uri,
    headers: &HeaderMap,
    body: &[u8],
) -> super::XResult<serde_json::Value> {
    use super::agent_chat::{browser_rooms, setup_grant};
    use sha2::{Digest, Sha256};

    if uri.query().is_some() || headers.contains_key(header::ORIGIN) {
        return Err(setup_grant::refused());
    }
    let mut auth = headers.get_all(header::AUTHORIZATION).iter();
    let token = auth.next().and_then(|h| h.to_str().ok()).and_then(|h| h.strip_prefix("Bearer "));
    let Some(token) = token.filter(|_| auth.next().is_none()) else {
        return Err(setup_grant::refused());
    };
    let claims = super::authn::verify_dispatch_jwt(app, token, &mount.signer, SETUP_METHOD).await?;
    let claims: SetupAssertion = serde_json::from_value(claims).map_err(|_| setup_grant::refused())?;
    let now = vlatproto::tid::now_micros() / 1_000_000;
    if claims.iat > now.saturating_add(5)
        || claims.exp <= now
        || claims.exp <= claims.iat
        || claims.exp > claims.iat.saturating_add(30)
        || claims.nbf.is_some_and(|nbf| nbf > now)
        || claims.jti.len() != 32
        || !claims.jti.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || claims.issuer != mount.issuer
        || claims.resource != mount.resource
        || claims.purpose != "setup"
        || !vlatproto::syntax::valid_did(&claims.owner)
        || claims.body_sha256 != hex::encode(Sha256::digest(body))
    {
        return Err(setup_grant::refused());
    }
    let binding =
        setup_grant::Evidence { client_id: claims.client, grant_id: claims.grant, correlation: claims.correlation }
            .binding(&mount.issuer, &mount.resource)?;
    let replay_key = format!("agent-setup-dispatch-assertion:{}:{}", mount.signer, claims.jti);
    if !super::internal::claim_replay_anywhere(app, &claims.owner, &replay_key, claims.exp as i64).await?
        || !super::internal::account_anywhere(app, &claims.owner).await.is_ok_and(|account| account.status.is_none())
        || app.get_private(&claims.owner, &binding.key).await?.as_ref() != Some(&binding.approved)
        || claims.exp <= vlatproto::tid::now_micros() / 1_000_000
    {
        return Err(setup_grant::refused());
    }
    let call: SetupCall = serde_json::from_slice(body).map_err(|_| setup_grant::refused())?;
    if call.jsonrpc != "2.0"
        || !(call.id.is_string() || call.id.is_i64() || call.id.is_u64())
        || call.method != "tools/call"
        || call.params.name != "spaces_chat_propose_room"
    {
        return Err(setup_grant::refused());
    }
    let result = browser_rooms::save_room_draft_checked(
        app,
        &claims.owner,
        call.params.arguments,
        Some((&binding.key, &binding.approved)),
    )
    .await?;
    Ok(serde_json::json!({
        "jsonrpc": "2.0",
        "id": call.id,
        "result": {
            "content": [{"type": "text", "text": result.to_string()}],
            "structuredContent": result
        }
    }))
}

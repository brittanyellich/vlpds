//! Opt-in subrouter for the rate-limited account service. A device
//! cookie alone never establishes a full owner session.
use super::super::authn::Auth;
use super::*;
use axum::{
    extract::{rejection::FormRejection, DefaultBodyLimit, State},
    response::IntoResponse,
    routing::get,
    Extension, Form, Router,
};
use std::sync::Arc;

// Never derive Debug or return extractor diagnostics for credential fields.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Submission {
    decision: String,
    csrf: String,
    digest: Option<String>,
    password: Option<String>,
    factor: Option<String>,
}
impl Controller {
    /// Only compose behind full account authentication. No public default mount.
    pub(super) fn review_routes(self: Arc<Self>) -> Router<Arc<App>> {
        Router::new()
            .route("/account/chat/ticket", axum::routing::post(ticket::issue))
            .route("/account/chat/review", get(page).post(submit))
            .layer(DefaultBodyLimit::max(8192))
            .layer(Extension(self))
    }
}
async fn page(
    State(app): State<Arc<App>>,
    Extension(c): Extension<Arc<Controller>>,
    Auth(owner): Auth,
    headers: HeaderMap,
) -> XResult<Response> {
    c.page(&app, &owner, &headers).await
}
async fn submit(
    State(app): State<Arc<App>>,
    Extension(c): Extension<Arc<Controller>>,
    Auth(owner): Auth,
    headers: HeaderMap,
    body: Result<Form<Submission>, FormRejection>,
) -> Response {
    let reject = || (StatusCode::FORBIDDEN, [(header::CACHE_CONTROL, "no-store")]).into_response();
    let Ok(Form(f)) = body else { return reject() };
    let approve = match f.decision.as_str() {
        "approve" => true,
        "deny" => false,
        _ => return reject(),
    };
    let auth = PasswordApproval {
        digest: f.digest.as_deref().unwrap_or_default(),
        password: f.password.as_deref().unwrap_or_default(),
        factor: f.factor.as_deref(),
    };
    if c.decide(&app, &owner, &headers, Decision { csrf: &f.csrf, approve }, &auth).await.is_err() {
        return reject();
    }
    (StatusCode::OK, [(header::CACHE_CONTROL, "no-store")], if approve { "Approved" } else { "Denied" }).into_response()
}

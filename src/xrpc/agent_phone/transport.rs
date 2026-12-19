//! Private routes only. Keep off the public router. No owner bearer ever
//! crosses into Chat. The host submits a signature, never its choice of key.
use super::*;
use crate::xrpc::authn::Auth;
use axum::{
    extract::{DefaultBodyLimit, State},
    routing::post,
    Extension, Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use std::sync::Arc;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Start {
    pickup: String,
    oauth: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    digest: String,
    signature: String,
}

fn bytes<const N: usize>(s: &str) -> XResult<[u8; N]> {
    B64.decode(s).map_err(|_| deny())?.try_into().map_err(|_| deny())
}

impl Controller {
    pub fn proof_routes(self: Arc<Self>) -> Router<Arc<App>> {
        Router::new()
            .route("/private/chat/start", post(start))
            .route("/private/chat/prove", post(prove))
            .layer(DefaultBodyLimit::max(1024))
            .layer(Extension(self))
    }
}

async fn start(
    State(app): State<Arc<App>>,
    Extension(c): Extension<Arc<Controller>>,
    Auth(owner): Auth,
    Json(body): Json<Start>,
) -> XResult<impl axum::response::IntoResponse> {
    let (challenge, terms) = c.reserve(&app, &owner, bytes(&body.pickup)?, bytes(&body.oauth)?).await?;
    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({
           "challenge":std::str::from_utf8(&challenge).map_err(|_|deny())?,
           "terms":std::str::from_utf8(&terms).map_err(|_|deny())?
        })),
    ))
}

async fn prove(
    State(app): State<Arc<App>>,
    Extension(c): Extension<Arc<Controller>>,
    Json(body): Json<Proof>,
) -> XResult<StatusCode> {
    let expected = bytes::<32>(&body.digest)?;
    let signature = bytes::<64>(&body.signature)?;
    c.verify_bound(&app, Some(expected), &signature).await?;
    Ok(StatusCode::NO_CONTENT)
}

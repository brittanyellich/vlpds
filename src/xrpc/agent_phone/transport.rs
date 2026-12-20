//! Private routes only. Keep off the public router. No owner bearer ever
//! crosses into Chat. The host submits a signature, never its choice of key.
use super::*;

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
    #[serde(rename = "ownerTicket")]
    owner_ticket: String,
    pickup: String,
    oauth: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    digest: String,
    signature: String,
}

pub(super) fn bytes<const N: usize>(s: &str) -> XResult<[u8; N]> {
    B64.decode(s).map_err(|_| deny())?.try_into().map_err(|_| deny())
}

/// Operator-supplied configuration only. Keep the listener absent by default.
/// The receipt pin is an independently reviewed literal SHA-256 SPKI digest.
/// The process connecting to this socket must enforce authenticated ingress.
pub struct PrivateProof {
    pub host_key: [u8; 32],
    pub receipt_pin_hex: String,
    pub client: String,
    pub resource: String,
    pub redirect: String,
}

impl PrivateProof {
    pub fn controller(self, app: &App) -> XResult<Controller> {
        let mut pin = [0; 32];
        hex::decode_to_slice(self.receipt_pin_hex, &mut pin).map_err(|_| deny())?;
        Controller::new(app, self.host_key, pin, self.client, self.resource, self.redirect)
    }
}

#[cfg(test)]
impl Controller {
    /// Never merge these endpoints into the public router. Use only on an
    /// isolated host behind the authenticated local transport.
    pub(super) async fn serve_private(
        self: Arc<Self>,
        app: Arc<App>,
        listener: tokio::net::TcpListener,
    ) -> std::io::Result<()> {
        if !listener.local_addr()?.ip().is_loopback() || app.config.legacy_pilot.as_ref() != Some(&self.pilot) {
            return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "private listener required"));
        }
        axum::serve(listener, self.proof_routes().with_state(app)).await
    }
    fn proof_routes(self: Arc<Self>) -> Router<Arc<App>> {
        // One pilot per listener. Charge before parsing, independent of
        // forwarding headers, request fields and signature validity.
        let attempts = Arc::new(std::sync::Mutex::new(std::collections::VecDeque::<std::time::Instant>::new()));
        let private =
            axum::middleware::from_fn(move |request: axum::extract::Request, next: axum::middleware::Next| {
                let attempts = attempts.clone();
                async move {
                    use axum::response::IntoResponse;
                    if request.uri().path() == "/private/chat/prove" {
                        let Ok(mut q) = attempts.lock() else { return StatusCode::SERVICE_UNAVAILABLE.into_response() };
                        while q.front().is_some_and(|at| at.elapsed().as_secs() >= 60) {
                            q.pop_front();
                        }
                        if q.len() >= 12 {
                            return StatusCode::TOO_MANY_REQUESTS.into_response();
                        }
                        q.push_back(std::time::Instant::now());
                    }
                    if ["forwarded", "x-forwarded-host", "x-forwarded-proto"]
                        .iter()
                        .any(|h| request.headers().contains_key(*h))
                    {
                        return StatusCode::BAD_REQUEST.into_response();
                    }
                    next.run(request).await
                }
            });
        Router::new()
            .route("/private/chat/start", post(start))
            .route("/private/chat/prove", post(prove))
            .layer(DefaultBodyLimit::max(1024))
            .layer(Extension(self))
            .layer(private)
    }
}

async fn start(
    State(app): State<Arc<App>>,
    Extension(c): Extension<Arc<Controller>>,
    headers: HeaderMap,
    body: Result<Json<Start>, axum::extract::rejection::JsonRejection>,
) -> XResult<impl axum::response::IntoResponse> {
    if headers.contains_key(header::AUTHORIZATION) || headers.contains_key(header::COOKIE) {
        return Err(deny());
    }
    let Json(body) = body.map_err(|_| deny())?;
    let (challenge, terms) =
        c.reserve(&app, bytes(&body.owner_ticket)?, bytes(&body.pickup)?, bytes(&body.oauth)?).await?;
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

#[cfg(unix)]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Authorize {
    session: String,
    action: String,
}

#[cfg(unix)]
async fn authorize(
    State(app): State<Arc<App>>,
    Extension(c): Extension<Arc<Controller>>,
    headers: HeaderMap,
    uri: axum::http::Uri,
    body: Result<Json<Authorize>, axum::extract::rejection::JsonRejection>,
) -> XResult<impl axum::response::IntoResponse> {
    if uri.query().is_some() || headers.contains_key(header::AUTHORIZATION) || headers.contains_key(header::COOKIE) {
        return Err(deny());
    }
    let Json(input) = body.map_err(|_| deny())?;
    let facts = c.authorize_session(&app, &input.session, &input.action).await.map_err(|_| deny())?;
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(facts)))
}

#[cfg(unix)]
pub(super) mod enrollment;
#[cfg(unix)]
mod ingress;

#[cfg(unix)]
mod socket;
#[cfg(unix)]
pub use socket::ProofSocket;

#[cfg(unix)]
pub use ingress::IngressPeer;

#[cfg(unix)]
mod translator;
#[cfg(unix)]
pub use translator::HostTranslator;

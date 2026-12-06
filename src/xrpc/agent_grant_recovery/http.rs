//! Private consent transport. Mount only on the trusted service listener.

use super::{CleanupTarget, Observation, Recovery, Request, State as GrantState};
use crate::xrpc::agent_chat::setup_grant;
use crate::xrpc::agent_dispatch::{Binding, Grant};
use crate::xrpc::{authn, App};
use axum::{
    extract::{DefaultBodyLimit, State},
    http::{header, HeaderMap, HeaderValue, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::sync::Arc;

pub const PATH: &str = "/internal/agent-grant-recovery";
pub const OWNER_SESSION_HEADER: &str = "x-vlpds-owner-session";

type ParticipantLookup = dyn Fn(&str) -> Vec<Binding> + Send + Sync;

type BindingLookup = dyn Fn(&str) -> Option<Binding> + Send + Sync;

#[derive(Clone)]
pub struct Mount {
    issuer: String,
    resource: String,
    service_digest: [u8; 32],
    binding: Arc<BindingLookup>,
    participant: Option<Arc<ParticipantLookup>>,
    setup_participants: bool,
    setup_grants: bool,
    enrollment_redirect: Option<String>,
    enrollment_oauth: Option<crate::xrpc::agent_chat::oauth_client::LoopbackOAuth>,
}

impl Mount {
    pub fn new(
        issuer: &str,
        service_token: &str,
        binding: impl Fn(&str) -> Option<Binding> + Send + Sync + 'static,
    ) -> anyhow::Result<Self> {
        Self::new_with_resource(issuer, &format!("{issuer}/mcp"), service_token, binding)
    }

    pub fn new_with_resource(
        issuer: &str,
        resource: &str,
        service_token: &str,
        binding: impl Fn(&str) -> Option<Binding> + Send + Sync + 'static,
    ) -> anyhow::Result<Self> {
        let url = reqwest::Url::parse(issuer)?;
        anyhow::ensure!(
            url.scheme() == "https" && url.origin().ascii_serialization() == issuer,
            "Grant recovery requires a canonical HTTPS issuer"
        );
        anyhow::ensure!(
            service_token.len() >= 32 && service_token.bytes().all(|byte| byte.is_ascii_graphic()),
            "Invalid grant recovery service token"
        );
        Ok(Self {
            issuer: issuer.into(),
            resource: resource.into(),
            service_digest: Sha256::digest(service_token).into(),
            binding: Arc::new(binding),
            participant: None,
            setup_participants: false,
            setup_grants: false,
            enrollment_redirect: None,
            enrollment_oauth: None,
        })
    }

    pub fn with_enrollment(mut self, redirect: String) -> anyhow::Result<Self> {
        crate::xrpc::agent_chat::enrollment::check_redirect(&redirect)?;
        self.enrollment_redirect = Some(redirect);
        Ok(self)
    }

    pub fn with_https_enrollment(
        mut self,
        client: &crate::oauth::client::PreviewClient,
        oauth: crate::xrpc::agent_chat::oauth_client::LoopbackOAuth,
    ) -> Self {
        self.enrollment_redirect = Some(client.redirect().into());
        self.enrollment_oauth = Some(oauth);
        self
    }

    pub fn with_participants(mut self, participant: impl Fn(&str) -> Vec<Binding> + Send + Sync + 'static) -> Self {
        self.participant = Some(Arc::new(participant));
        self
    }

    pub fn with_setup_participants(mut self) -> Self {
        self.setup_participants = true;
        self
    }

    pub fn with_setup_grants(mut self) -> anyhow::Result<Self> {
        anyhow::ensure!(
            self.setup_participants && setup_grant::supported(&self.issuer, &self.resource),
            "Setup grants require the issuer's versioned draft-room profile"
        );
        self.setup_grants = true;
        Ok(self)
    }

    async fn participants(&self, app: &App, owner: &str) -> Vec<Binding> {
        let mut bindings = self.participant.as_ref().map(|allowed| allowed(owner)).unwrap_or_default();
        if self.setup_participants {
            if let Ok(setup) = crate::xrpc::agent_chat::browser_rooms::setup_participant_bindings(app, owner).await {
                bindings.extend(setup);
            }
        }
        bindings
    }

    pub fn private_router(&self, app: Arc<App>) -> Router {
        Router::new().route(PATH, post(request)).layer(DefaultBodyLimit::max(16 * 1024)).with_state((app, self.clone()))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Evidence {
    approval: String,
    client_id: String,
    grant_id: String,
    correlation: String,
}

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "kebab-case")]
enum Operation {
    Owner,
    SetupOwner,
    SetupApprove(setup_grant::Evidence),
    SetupInspect(setup_grant::Evidence),
    SetupRevoke(setup_grant::Evidence),
    SetupIssuerRevoked {
        owner: String,
        #[serde(flatten)]
        evidence: setup_grant::Evidence,
    },
    LoginStart {
        handle: String,
    },
    SetupLoginStart {
        handle: String,
    },
    LoginFinish {
        issuer: String,
        state: String,
        code: String,
        context: String,
    },
    EnrollmentStart,
    ParticipantEnrollmentStatus {
        binding: Binding,
    },
    ParticipantEnrollmentStart {
        binding: Binding,
    },
    ParticipantEnrollmentFinish {
        binding: Binding,
        state: String,
        issuer: String,
        code: String,
    },
    EnrollmentStatus,
    EnrollmentFinish {
        state: String,
        issuer: String,
        code: String,
    },
    #[serde(rename_all = "camelCase")]
    Begin {
        approval: String,
        client_id: String,
        binding: Binding,
    },
    #[serde(rename_all = "camelCase")]
    BeginParticipant {
        approval: String,
        client_id: String,
        binding: Binding,
    },
    InspectGrant(Evidence),
    Approve(Evidence),
    Revoke(Evidence),
    IssuerCleaned(Evidence),
    IssuerRevoked {
        owner: String,
        #[serde(flatten)]
        evidence: Evidence,
    },
}

fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a HeaderValue> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?;
    values.next().is_none().then_some(value)
}

async fn request(
    State((app, mount)): State<(Arc<App>, Mount)>,
    uri: Uri,
    headers: HeaderMap,
    Json(operation): Json<Operation>,
) -> Response {
    let denied = || ([(header::CACHE_CONTROL, "no-store")], StatusCode::FORBIDDEN).into_response();
    let Some(service) = single_header(&headers, "authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
    else {
        return denied();
    };
    if uri.query().is_some()
        || headers.contains_key(header::ORIGIN)
        || !crate::auth::ct_eq(&Sha256::digest(service), &mount.service_digest)
    {
        return denied();
    }
    use crate::xrpc::agent_chat::login;
    match &operation {
        Operation::SetupIssuerRevoked { owner, evidence } => {
            if !mount.setup_grants || !vlatproto::syntax::valid_did(owner) {
                return denied();
            }
            let Ok(binding) = evidence.binding(&mount.issuer, &mount.resource) else { return denied() };
            return if setup_grant::change(&app, owner, binding, true).await.is_ok() {
                ([(header::CACHE_CONTROL, "no-store")], StatusCode::NO_CONTENT).into_response()
            } else {
                denied()
            };
        }
        Operation::IssuerRevoked { owner, evidence } => {
            if !vlatproto::syntax::valid_did(owner) {
                return denied();
            }
            let recovery = Recovery::for_preview_owner(&app, owner.clone());
            let grant = Grant { issuer: &mount.issuer, resource: &mount.resource, id: &evidence.grant_id, owner };
            let observed = Observation { grant, client: &evidence.client_id, correlation: &evidence.correlation };
            return if recovery.issuer_revoked_client(&evidence.approval, &observed).await.is_ok() {
                ([(header::CACHE_CONTROL, "no-store")], StatusCode::NO_CONTENT).into_response()
            } else {
                denied()
            };
        }
        Operation::LoginStart { handle } | Operation::SetupLoginStart { handle } => {
            let Some(oauth) = &mount.enrollment_oauth else { return denied() };
            let Some(owner) = login::owner_for_handle(&app, handle).await else { return denied() };
            let setup = matches!(operation, Operation::SetupLoginStart { .. });
            let allowed = if setup {
                mount.setup_participants
            } else {
                (mount.binding)(&owner).is_some() || !mount.participants(&app, &owner).await.is_empty()
            };
            if !allowed {
                return denied();
            }
            return match login::start(&app, oauth, &owner, setup).await {
                Some(started) => ([(header::CACHE_CONTROL, "no-store")], Json(started)).into_response(),
                None => denied(),
            };
        }
        Operation::LoginFinish { issuer, state, code, context } => {
            let Some(oauth) = &mount.enrollment_oauth else { return denied() };
            return match login::finish(&app, oauth, issuer, state, code, context).await {
                Some(session) => {
                    ([(header::CACHE_CONTROL, "no-store")], Json(json!({"session": session}))).into_response()
                }
                None => denied(),
            };
        }
        _ => {}
    }
    let Some(session) = single_header(&headers, OWNER_SESSION_HEADER) else {
        return denied();
    };
    if matches!(operation, Operation::SetupOwner) {
        if !mount.setup_participants {
            return denied();
        }
        let Some(owner) = login::verify(&app, session.to_str().unwrap_or(""), true).await else { return denied() };
        return ([(header::CACHE_CONTROL, "no-store")], Json(json!({"did": owner}))).into_response();
    }
    if let Operation::SetupApprove(evidence) | Operation::SetupInspect(evidence) | Operation::SetupRevoke(evidence) =
        &operation
    {
        if !mount.setup_grants {
            return denied();
        }
        let Some(owner) = login::verify(&app, session.to_str().unwrap_or(""), true).await else { return denied() };
        let Ok(binding) = evidence.binding(&mount.issuer, &mount.resource) else { return denied() };
        return match operation {
            Operation::SetupInspect(_) => match app.get_private(&owner, &binding.key).await {
                Ok(Some(bytes)) if bytes == binding.approved => {
                    ([(header::CACHE_CONTROL, "no-store")], Json(json!({"approved": true}))).into_response()
                }
                Ok(_) => ([(header::CACHE_CONTROL, "no-store")], StatusCode::NOT_FOUND).into_response(),
                Err(_) => ([(header::CACHE_CONTROL, "no-store")], StatusCode::SERVICE_UNAVAILABLE).into_response(),
            },
            _ => {
                let revoke = matches!(operation, Operation::SetupRevoke(_));
                if setup_grant::change(&app, &owner, binding, revoke).await.is_ok() {
                    ([(header::CACHE_CONTROL, "no-store")], StatusCode::NO_CONTENT).into_response()
                } else {
                    denied()
                }
            }
        };
    }
    let recovery = if session.as_bytes().starts_with(b"Preview ") {
        let Some(owner) = login::verify(&app, session.to_str().unwrap_or(""), false).await else { return denied() };
        Recovery::for_preview_owner(&app, owner)
    } else {
        let (parts, _) =
            axum::http::Request::builder().header(header::AUTHORIZATION, session).body(()).unwrap().into_parts();
        let Ok(credentials) = authn::authenticate(&app, &parts).await else { return denied() };
        let Ok(recovery) = Recovery::for_session(&app, &credentials).await else { return denied() };
        recovery
    };
    let mut response = match operation {
        Operation::EnrollmentStatus
        | Operation::EnrollmentStart
        | Operation::EnrollmentFinish { .. }
        | Operation::ParticipantEnrollmentStatus { .. }
        | Operation::ParticipantEnrollmentStart { .. }
        | Operation::ParticipantEnrollmentFinish { .. } => enroll(&app, &mount, recovery.owner(), operation).await,
        _ => execute(&app, &mount, &recovery, operation).await,
    };
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn enroll(app: &App, mount: &Mount, owner: &str, operation: Operation) -> Response {
    use crate::xrpc::agent_chat::{enrollment, oauth_client::LoopbackOAuth};
    let denied = || StatusCode::FORBIDDEN.into_response();
    let Some(redirect) = &mount.enrollment_redirect else { return denied() };
    let participant = match &operation {
        Operation::ParticipantEnrollmentStatus { binding }
        | Operation::ParticipantEnrollmentStart { binding }
        | Operation::ParticipantEnrollmentFinish { binding, .. } => Some(binding),
        _ => None,
    };
    let agent = participant.is_some();
    let binding = match participant {
        Some(binding) if mount.participants(app, owner).await.contains(binding) => binding.clone(),
        Some(_) => return denied(),
        None => match (mount.binding)(owner) {
            Some(binding) => binding,
            None => return denied(),
        },
    };
    let Ok(oauth) = mount.enrollment_oauth.clone().map_or_else(|| LoopbackOAuth::new(&app.public_url), Ok) else {
        return denied();
    };
    match operation {
        Operation::EnrollmentStatus | Operation::ParticipantEnrollmentStatus { .. } => {
            use crate::xrpc::agent_chat::credentials;
            let status = if agent {
                credentials::is_agent_enrolled(app, owner, &binding).await
            } else {
                credentials::is_enrolled(app, owner, &binding).await
            };
            match status {
                Ok(enrolled) => Json(json!({"enrolled": enrolled})).into_response(),
                Err(_) => denied(),
            }
        }
        Operation::EnrollmentStart | Operation::ParticipantEnrollmentStart { .. } => {
            match enrollment::start(app, &oauth, owner, &binding, redirect, agent).await {
                Ok(started) => Json(started).into_response(),
                Err(_) => denied(),
            }
        }
        Operation::EnrollmentFinish { state, issuer, code }
        | Operation::ParticipantEnrollmentFinish { state, issuer, code, .. } => {
            match enrollment::finish(
                app,
                &oauth,
                owner,
                &binding,
                enrollment::Callback { state: &state, issuer: &issuer, code: &code },
                agent,
            )
            .await
            {
                Ok(true) => StatusCode::NO_CONTENT.into_response(),
                Ok(false) => StatusCode::CONFLICT.into_response(),
                Err(_) => denied(),
            }
        }
        _ => denied(),
    }
}

async fn execute(app: &App, mount: &Mount, recovery: &Recovery<'_>, operation: Operation) -> Response {
    let denied = || StatusCode::FORBIDDEN.into_response();
    match operation {
        Operation::SetupOwner
        | Operation::SetupApprove(_)
        | Operation::SetupInspect(_)
        | Operation::SetupRevoke(_)
        | Operation::SetupIssuerRevoked { .. }
        | Operation::LoginStart { .. }
        | Operation::SetupLoginStart { .. }
        | Operation::LoginFinish { .. }
        | Operation::EnrollmentStatus
        | Operation::IssuerRevoked { .. } => denied(),
        Operation::Owner => {
            let owner = recovery.owner();
            let binding = (mount.binding)(owner);
            let participants = mount.participants(app, owner).await;
            if binding.is_none() && participants.is_empty() {
                return denied();
            }
            Json(json!({"did": owner, "binding": binding, "participants": participants})).into_response()
        }
        operation @ (Operation::Begin { .. } | Operation::BeginParticipant { .. }) => {
            let shared = matches!(operation, Operation::BeginParticipant { .. });
            let (approval, client_id, binding) = match operation {
                Operation::Begin { approval, client_id, binding }
                | Operation::BeginParticipant { approval, client_id, binding } => (approval, client_id, binding),
                _ => unreachable!(),
            };
            let permitted = if shared {
                mount.participants(app, recovery.owner()).await.contains(&binding)
            } else {
                (mount.binding)(recovery.owner()).as_ref() == Some(&binding)
            };
            if !permitted {
                return denied();
            }
            let mut request_digest = [0; 32];
            if hex::decode_to_slice(&approval, &mut request_digest).is_err() {
                return denied();
            }
            let request = Request {
                issuer: mount.issuer.clone(),
                resource: mount.resource.clone(),
                client: client_id,
                request_digest,
                binding,
            };
            let result = if shared {
                recovery.begin_participant_issuance(&approval, request).await
            } else {
                recovery.begin_issuance(&approval, request).await
            };
            match result {
                Ok(Some(correlation)) => Json(json!({"correlation": correlation})).into_response(),
                Ok(None) => StatusCode::CONFLICT.into_response(),
                Err(_) => denied(),
            }
        }
        operation => {
            let evidence = match &operation {
                Operation::InspectGrant(evidence)
                | Operation::Approve(evidence)
                | Operation::Revoke(evidence)
                | Operation::IssuerCleaned(evidence) => evidence,
                _ => unreachable!(),
            };
            let grant = Grant {
                issuer: &mount.issuer,
                resource: &mount.resource,
                id: &evidence.grant_id,
                owner: recovery.owner(),
            };
            let observed = Observation { grant, client: &evidence.client_id, correlation: &evidence.correlation };
            if matches!(operation, Operation::InspectGrant(_)) {
                return match recovery.get(&evidence.approval).await {
                    Ok(Some(intent))
                        if recovery.check_observation(&intent, &observed).is_ok()
                            && matches!(&intent.state, GrantState::Bound { grant } if grant == &evidence.grant_id) =>
                    {
                        Json(intent.request.binding).into_response()
                    }
                    Ok(_) => StatusCode::NOT_FOUND.into_response(),
                    Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
                };
            }
            let success = match operation {
                Operation::Approve(_) => matches!(recovery.issued(&evidence.approval, &observed).await, Ok(true)),
                Operation::Revoke(_) => recovery.reconcile_lost_redirect(&evidence.approval, &observed).await.is_ok(),
                Operation::IssuerCleaned(_) => {
                    recovery.acknowledge(&evidence.approval, &evidence.grant_id, CleanupTarget::Issuer).await.is_ok()
                }
                _ => unreachable!(),
            };
            if success {
                StatusCode::NO_CONTENT.into_response()
            } else {
                denied()
            }
        }
    }
}

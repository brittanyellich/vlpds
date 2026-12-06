//! One-time, owner-bound PAR and callback state for preview enrollment.

use super::{credentials, oauth_client::LoopbackOAuth};
use crate::oauth::util::{b64u, b64u_decode, now_secs, random_id};
use crate::secrets::Purpose;
use crate::xrpc::{
    agent_dispatch::{verify_binding, verify_participant, Binding},
    cas::{Cond, Op},
    App, XResult, XrpcError,
};
use bytes::Bytes;
use p256::{ecdsa::SigningKey, elliptic_curve::Generate};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

#[derive(Serialize, Deserialize)]
struct Pending {
    binding: Binding,
    client: String,
    redirect: String,
    private_key: String,
    verifier: String,
    state: String,
    expires: i64,
}

impl Drop for Pending {
    fn drop(&mut self) {
        self.private_key.zeroize();
        self.verifier.zeroize();
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Authorization {
    pub client_id: String,
    pub request_uri: String,
    pub authorization_url: String,
    pub state: String,
}

fn denied() -> XrpcError {
    XrpcError::bad(
        "PreviewAuthorizationUnavailable",
        "Preview authorization is stale or does not match the owner and Space",
    )
}

fn state_row(binding: &Binding, agent: bool) -> XResult<String> {
    let binding = serde_json::to_vec(binding).map_err(XrpcError::from_err)?;
    let prefix = if agent { "agent-chat-participant-consent" } else { "agent-chat-consent" };
    Ok(format!("{prefix}/v1/{}", hex::encode(Sha256::digest(binding))))
}

async fn decode(app: &App, owner: &str, row: &str, raw: &Bytes) -> XResult<Pending> {
    let encrypted = std::str::from_utf8(raw).map_err(|_| denied())?;
    let opened = app
        .secrets
        .unwrap(Purpose::SpacesChatCredential, &format!("{owner}/{row}"), encrypted)
        .await
        .map_err(|_| denied())?;
    serde_json::from_slice(&opened.plaintext).map_err(|_| denied())
}

pub fn check_redirect(redirect: &str) -> anyhow::Result<()> {
    let redirect = reqwest::Url::parse(redirect)?;
    anyhow::ensure!(
        redirect.scheme() == "http"
            && redirect.host_str() == Some("127.0.0.1")
            && redirect.port().is_some()
            && redirect.username().is_empty()
            && redirect.password().is_none()
            && redirect.query().is_none()
            && redirect.fragment().is_none(),
        "EXP-711 enrollment requires an explicit loopback callback"
    );
    Ok(())
}

pub(crate) async fn start(
    app: &App,
    oauth: &LoopbackOAuth,
    owner: &str,
    binding: &Binding,
    redirect: &str,
    agent: bool,
) -> XResult<Authorization> {
    verify_enrollment_binding(app, owner, binding, agent).await?;
    start_bound(app, oauth, owner, binding, redirect, agent, None).await
}

pub(super) async fn start_browser(
    app: &App,
    oauth: &LoopbackOAuth,
    subject: &str,
    binding: &Binding,
    redirect: &str,
    operation: &str,
) -> XResult<Authorization> {
    if binding.agent != subject {
        return Err(denied());
    }
    start_bound(app, oauth, subject, binding, redirect, false, Some(operation)).await
}

async fn start_bound(
    app: &App,
    oauth: &LoopbackOAuth,
    owner: &str,
    binding: &Binding,
    redirect: &str,
    agent: bool,
    browser_operation: Option<&str>,
) -> XResult<Authorization> {
    let browser = browser_operation.is_some();
    if oauth.origin() != app.public_url {
        return Err(denied());
    }
    let row = consent_row(binding, agent, browser)?;
    let previous = app.get_private(owner, &row).await?;
    if let Some(ref raw) = previous {
        if decode(app, owner, &row, raw).await?.expires > now_secs() {
            return Err(denied());
        }
    }
    let scope = credentials::requested_scope(binding).ok_or_else(denied)?;
    let client = if let Some(client) = &app.config.preview_oauth_client {
        if redirect != client.redirect() {
            return Err(denied());
        }
        let subject = if agent { &binding.agent } else { owner };
        client.scoped_client_id(app, subject, &scope).await.map_err(|_| denied())?
    } else {
        check_redirect(redirect).map_err(|_| denied())?;
        reqwest::Url::parse_with_params("http://localhost", [("scope", scope.as_str()), ("redirect_uri", redirect)])
            .map_err(|_| denied())?
            .to_string()
    };
    let state = match browser_operation {
        Some(operation) if app.config.preview_oauth_client.is_some() => random_id(&format!("room.{operation}."), 32),
        _ => random_id("mcp-", 32),
    };
    let verifier = Zeroizing::new(random_id("", 32));
    let challenge = b64u(Sha256::digest(verifier.as_bytes()));
    let key = SigningKey::generate();
    let mut fields = vec![
        ("client_id", client.as_str()),
        ("response_type", "code"),
        ("redirect_uri", redirect),
        ("scope", scope.as_str()),
        ("state", state.as_str()),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
    ];
    if agent || browser {
        fields.push(("login_hint", &binding.agent));
    }
    if browser && app.config.preview_oauth_client.is_none() {
        fields.push(("response_mode", "fragment"));
    }
    let request_uri = oauth.par(&key, &fields).await.ok_or_else(denied)?;
    let pending = Pending {
        binding: binding.clone(),
        client: client.clone(),
        redirect: redirect.into(),
        private_key: b64u(key.to_bytes()),
        verifier: verifier.to_string(),
        state: state.clone(),
        expires: now_secs() + 120,
    };
    let bytes = Zeroizing::new(serde_json::to_vec(&pending).map_err(XrpcError::from_err)?);
    let encrypted = app
        .secrets
        .wrap(Purpose::SpacesChatCredential, &format!("{owner}/{row}"), &bytes)
        .await
        .map_err(|_| denied())?;
    if !app
        .private_cas(owner, vec![Cond::eq(&row, previous)], vec![Op::put(&row, Some(Bytes::from(encrypted)))])
        .await?
        .applied
    {
        return Err(denied());
    }
    let authorization_url = reqwest::Url::parse_with_params(
        &format!("{}/oauth/authorize", app.public_url),
        [("client_id", &client), ("request_uri", &request_uri)],
    )
    .map_err(|_| denied())?
    .to_string();
    Ok(Authorization { client_id: client, request_uri, authorization_url, state })
}

pub(crate) struct Callback<'a> {
    pub state: &'a str,
    pub issuer: &'a str,
    pub code: &'a str,
}

pub(crate) async fn finish(
    app: &App,
    oauth: &LoopbackOAuth,
    owner: &str,
    binding: &Binding,
    callback: Callback<'_>,
    agent: bool,
) -> XResult<bool> {
    finish_bound(app, oauth, owner, binding, callback, agent, false).await
}

pub(super) async fn finish_browser(
    app: &App,
    oauth: &LoopbackOAuth,
    subject: &str,
    binding: &Binding,
    callback: Callback<'_>,
) -> XResult<bool> {
    if binding.agent != subject {
        return Err(denied());
    }
    finish_bound(app, oauth, subject, binding, callback, false, true).await
}

fn consent_row(binding: &Binding, agent: bool, browser: bool) -> XResult<String> {
    let row = state_row(binding, agent)?;
    Ok(if browser { format!("browser-{row}") } else { row })
}

async fn finish_bound(
    app: &App,
    oauth: &LoopbackOAuth,
    owner: &str,
    binding: &Binding,
    Callback { state, issuer, code }: Callback<'_>,
    agent: bool,
    browser: bool,
) -> XResult<bool> {
    if issuer != app.public_url || oauth.origin() != issuer {
        return Err(denied());
    }
    let row = consent_row(binding, agent, browser)?;
    let raw = app.get_private(owner, &row).await?.ok_or_else(denied)?;
    let pending = decode(app, owner, &row, &raw).await?;
    if &pending.binding != binding || !crate::auth::ct_eq(pending.state.as_bytes(), state.as_bytes()) {
        return Err(denied());
    }
    // Consume first, including expired state. No second exchange is permitted.
    if !app.private_cas(owner, vec![Cond::eq(&row, Some(raw))], vec![Op::put(row.clone(), None)]).await?.applied
        || pending.expires <= now_secs()
    {
        return Err(denied());
    }
    if !browser {
        verify_enrollment_binding(app, owner, binding, agent).await?;
    }
    let key = Zeroizing::new(b64u_decode(&pending.private_key).ok_or_else(denied)?);
    let signing_key = SigningKey::from_slice(&key).map_err(|_| denied())?;
    let tokens = oauth
        .exchange(&signing_key, &pending.client, &pending.redirect, code, &pending.verifier)
        .await
        .ok_or_else(denied)?;
    if browser {
        credentials::enroll_subject(app, binding, &pending.client, &key, &tokens.refresh, owner).await
    } else if agent {
        credentials::enroll_agent(app, owner, binding, &pending.client, &key, &tokens.refresh).await
    } else {
        credentials::enroll(app, owner, binding, &pending.client, &key, &tokens.refresh).await
    }
}

async fn verify_enrollment_binding(app: &App, owner: &str, binding: &Binding, agent: bool) -> XResult<()> {
    if agent {
        verify_participant(app, owner, binding).await
    } else {
        verify_binding(app, owner, binding).await
    }
}

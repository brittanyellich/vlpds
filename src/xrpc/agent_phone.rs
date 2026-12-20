//! Private Chat decision controller. Opt-in account review only.
//! An authenticated Chat adapter supplies the pickup and OAuth commitments.
//! The browser never selects a subject, scope, host, redirect or client.
//! Configure a dedicated approval signing key, separate from receipt TLS.
//! Issuance must recheck the owner epoch because the two DIDs commit independently.
pub(crate) mod controls;
pub use controls::Control;
mod grants;
mod participant;
mod review;
pub use participant::ParticipantSession;
#[cfg(unix)]
pub mod startup;
pub(super) mod ticket;
mod transport;
use super::{
    agent_binding::{observe, PairStatus},
    agent_host_proof::{HostPolicy, Purpose},
    agent_legacy::{self, Pilot},
    agent_provisioning::active_owner,
    authn::Credentials,
    cas::{Cond, Op},
    internal, oauth, server, App, XResult,
};
use crate::oauth::store;
use crate::{agent_session_fence::review_barrier, oauth::util::html_escape};
use axum::{
    http::{header, HeaderMap, StatusCode},
    response::Response,
};
use bytes::Bytes;
pub use grants::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
pub use transport::PrivateProof;
#[cfg(unix)]
pub use transport::{HostTranslator, IngressPeer, ProofSocket};
use vlatproto::xrpc::XrpcError;

const SLOT: &str = "agent-access/v1/chat-review";
const POLICY: &str = "chat-participant-v1:list_rooms,start,history,send";
fn deny() -> XrpcError {
    XrpcError::auth("Chat review unavailable")
}
fn encode<T: Serialize>(t: &T) -> XResult<Bytes> {
    serde_json::to_vec(t).map(Bytes::from).map_err(XrpcError::from_err)
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Terms {
    pilot: Pilot,
    client: String,
    resource: String,
    redirect: String,
    policy: String,
    id: [u8; 32],
    pickup: [u8; 32],
    oauth_request: [u8; 32],
    incarnation: [u8; 32],
    owner_epoch: String,
    agent_epoch: String,
    created: u64,
    expires: u64,
}

impl Terms {
    fn digest(&self) -> XResult<[u8; 32]> {
        Ok(Sha256::digest(encode(self)?).into())
    }
    fn current(&self) -> bool {
        self.expires.checked_sub(self.created) == Some(300)
            && (self.created..self.expires).contains(&server::now_secs())
    }
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Review {
    terms: Terms,
    ready: bool,
    // Never authority by itself. Issuance also needs the matching device seal.
    proposed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    participant: Option<ParticipantSession>,
}

/// Server configuration only. The client, resource and redirect are exact
/// registered HTTPS values checked by the upstream confidential app adapter.
pub struct Controller {
    #[cfg(unix)]
    enrollment: transport::enrollment::Enrollment,
    pilot: Pilot,
    host: HostPolicy,
    issuer: String,
    client: String,
    resource: String,
    redirect: String,
}

impl Controller {
    pub fn new(
        app: &App,
        key: [u8; 32],
        receipt_spki_sha256: [u8; 32],
        client: String,
        resource: String,
        redirect: String,
    ) -> XResult<Self> {
        let pilot = app.config.legacy_pilot.clone().ok_or_else(deny)?;
        dedicated_key(&pilot.host_spki_sha256, &receipt_spki_sha256)?;
        let issuer = app.config.public_url.trim_end_matches('/').to_owned();
        let host = HostPolicy::new(&pilot.owner, &pilot.agent, &issuer, key, pilot.host_spki_sha256)?;
        for url in [&client, &resource, &redirect] {
            if !reqwest::Url::parse(url).is_ok_and(|u| {
                u.scheme() == "https" && u.username().is_empty() && u.password().is_none() && u.fragment().is_none()
            }) {
                return Err(deny());
            }
        }
        Ok(Self {
            #[cfg(unix)]
            enrollment: transport::enrollment::Enrollment::new(key),
            pilot,
            host,
            issuer,
            client,
            resource,
            redirect,
        })
    }

    async fn binding(&self, app: &App) -> XResult<(Vec<Cond>, [u8; 32])> {
        let p = &self.pilot;
        if app.config.legacy_pilot.as_ref() != Some(p)
            || internal::account_anywhere(app, &p.agent).await?.status.is_some()
        {
            return Err(deny());
        }
        let raw = app.get_private(&p.agent, agent_legacy::KEY).await?.ok_or_else(deny)?;
        let receipt: serde_json::Value = serde_json::from_slice(&raw).map_err(|_| deny())?;
        if receipt["pilot"] != serde_json::to_value(p).map_err(XrpcError::from_err)? {
            return Err(deny());
        }
        let (guard, inc) = review_barrier(app, &p.agent, &p.owner).await?;
        Ok((vec![guard, Cond::eq(agent_legacy::KEY, Some(raw))], inc))
    }

    async fn store(
        &self,
        app: &App,
        mut guards: Vec<Cond>,
        old: Bytes,
        review: &Review,
        host: (Cond, Op),
    ) -> XResult<()> {
        guards.push(Cond::eq(SLOT, Some(old)));
        guards.push(server::auth_epoch_cond(&review.terms.agent_epoch));
        guards.push(host.0);
        let ops = vec![Op::put(SLOT, Some(encode(review)?)), host.1];
        if server::auth_epoch(app, &self.pilot.owner).await? != review.terms.owner_epoch
            || !review.terms.current()
            || !app.private_cas(&self.pilot.agent, guards, ops).await?.applied
        {
            return Err(deny());
        }
        Ok(())
    }

    // Consume the fresh, request-bound proof in the owner partition first.
    // Failed second writes burn the proof. A retry requires a new review.
    async fn consume_owner(&self, app: &App, t: &Terms) -> XResult<()> {
        let name = format!("agent-access/v1/used/{}", hex::encode(t.digest()?));
        let guards = vec![server::auth_epoch_cond(&t.owner_epoch), Cond::eq(&name, None)];
        let used = Op::put(name, Some(encode(&t.expires)?));
        if !t.current() || !app.private_cas(&self.pilot.owner, guards, vec![used]).await?.applied {
            return Err(deny());
        }
        Ok(())
    }

    pub async fn start(
        &self,
        app: &App,
        owner: &Credentials,
        pickup: [u8; 32],
        oauth_request: [u8; 32],
    ) -> XResult<Bytes> {
        let ticket = self.mint_ticket(app, owner, pickup, oauth_request).await?;
        Ok(self.reserve(app, ticket, pickup, oauth_request).await?.0)
    }

    async fn proposal(&self, app: &App, pickup: [u8; 32], oauth_request: [u8; 32]) -> XResult<(Vec<Cond>, Terms)> {
        let p = &self.pilot;
        if pickup == [0; 32] || oauth_request == [0; 32] {
            return Err(deny());
        }
        let (mut guards, incarnation) = self.binding(app).await?;
        let prior = app.get_private(&p.agent, SLOT).await?;
        if let Some(bytes) = &prior {
            let old: Review = serde_json::from_slice(bytes).map_err(|_| deny())?;
            if old.terms.expires > server::now_secs() {
                return Err(deny());
            }
        }
        let created = server::now_secs();
        let terms = Terms {
            pilot: p.clone(),
            client: self.client.clone(),
            resource: self.resource.clone(),
            redirect: self.redirect.clone(),
            policy: POLICY.into(),
            id: rand::random(),
            pickup,
            oauth_request,
            incarnation,
            owner_epoch: server::auth_epoch(app, &p.owner).await?,
            agent_epoch: server::auth_epoch(app, &p.agent).await?,
            created,
            expires: created + 300,
        };
        guards.push(Cond::eq(SLOT, prior));
        guards.push(server::auth_epoch_cond(&terms.agent_epoch));
        Ok((guards, terms))
    }
    async fn reserve(
        &self,
        app: &App,
        secret: [u8; 32],
        pickup: [u8; 32],
        oauth_request: [u8; 32],
    ) -> XResult<(Bytes, Bytes)> {
        let (guards, terms) = self.proposal(app, pickup, oauth_request).await?;
        let permit = self.permit(app, secret, &terms).await?;
        let digest = terms.digest()?;
        let review = Review { terms, ready: false, proposed: None, participant: None };
        let ops = vec![Op::put(SLOT, Some(encode(&review)?))];
        let terms = encode(&review.terms)?;
        let challenge = self.host.start_ticket(app, permit, digest, guards, ops).await?;
        Ok((challenge, terms))
    }

    async fn load(&self, app: &App) -> XResult<(Review, Bytes, Vec<Cond>)> {
        let raw = app.get_private(&self.pilot.agent, SLOT).await?.ok_or_else(deny)?;
        let review: Review = serde_json::from_slice(&raw).map_err(|_| deny())?;
        let t = &review.terms;
        let (guards, inc) = self.binding(app).await?;
        if !t.current()
            || t.pilot != self.pilot
            || t.incarnation != inc
            || t.client != self.client
            || t.redirect != self.redirect
            || t.resource != self.resource
            || t.policy != POLICY
            || review.proposed.is_some()
        {
            return Err(deny());
        }
        Ok((review, raw, guards))
    }

    pub async fn verify_host(&self, app: &App, signature: &[u8]) -> XResult<()> {
        self.verify_bound(app, None, signature).await
    }

    async fn verify_bound(&self, app: &App, expected: Option<[u8; 32]>, signature: &[u8]) -> XResult<()> {
        let (mut review, raw, guards) = self.load(app).await?;
        let digest = review.terms.digest()?;
        if expected.is_some_and(|d| d != digest) || review.ready {
            return Err(deny());
        }
        let (_, guard, op) = self.host.prepare_verify(app, Purpose::ChatParticipant, digest, signature).await?;
        review.ready = true;
        self.store(app, guards, raw, &review, (guard, op)).await
    }

    async fn browser(&self, app: &App, owner: &Credentials, headers: &HeaderMap, review: &Review) -> XResult<String> {
        if !review.ready || active_owner(app, owner).await? != self.pilot.owner {
            return Err(deny());
        }
        let device = oauth::device_cookie_id(headers).ok_or_else(deny)?;
        let browser = store::get_device(app, &device).await.map_err(|_| deny())?.ok_or_else(deny)?;
        if browser.id != device
            || !oauth::device_accounts(app, &browser).await.iter().any(|(did, _)| did == &self.pilot.owner)
        {
            return Err(deny());
        }
        Ok(oauth::device_csrf(app, &device, &format!("chat-review:{}", hex::encode(review.terms.digest()?))))
    }

    /// The account middleware supplies the current full session. A raw
    /// device cookie alone cannot select the authenticated owner.
    pub async fn page(&self, app: &App, owner: &Credentials, headers: &HeaderMap) -> XResult<Response> {
        let (review, _, _) = self.load(app).await?;
        let csrf = self.browser(app, owner, headers, &review).await?;
        // The account UI carries the full session on both requests. Return
        // only display fields and form bindings, never the private reservation.
        if headers.get(header::ACCEPT).is_some_and(|v| v == "application/json") {
            use axum::response::IntoResponse;
            let t = &review.terms;
            return Ok((
                [
                    (header::CACHE_CONTROL, "no-store"),
                    (header::VARY, "Accept"),
                    (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                ],
                axum::Json(serde_json::json!({
                    "owner": t.pilot.owner, "agent":t.pilot.agent, "client":t.client,
                    "resource":t.resource,"redirect":t.redirect,"policy":t.policy,
                    "host":hex::encode(t.pilot.host_spki_sha256),"csrf":csrf,"digest":hex::encode(t.digest()?)
                })),
            )
                .into_response());
        }
        Ok(oauth::html(
            app,
            StatusCode::OK,
            crate::oauth::ui::page(
                &oauth::brand(app),
                "Review Chat access",
                &render(&review.terms, &csrf, review.terms.digest()?),
            ),
            &[],
            None,
        ))
    }

    /// Invoke only for a same-origin form POST in the rate-limited account router.
    pub async fn decide<A: OwnerAuthentication>(
        &self,
        app: &App,
        owner: &Credentials,
        headers: &HeaderMap,
        form: Decision<'_>,
        auth: &A,
    ) -> XResult<()> {
        if headers.get(header::ORIGIN).and_then(|h| h.to_str().ok()) != Some(self.issuer.as_str())
            || headers.get("sec-fetch-site").is_some_and(|h| h != "same-origin")
        {
            return Err(deny());
        }
        let (mut review, raw, mut guards) = self.load(app).await?;
        if self.browser(app, owner, headers, &review).await? != form.csrf {
            return Err(deny());
        }
        let p = &self.pilot;
        if form.approve {
            // A delayed participant proof must leave the request open for retry.
            // Refusal remains available even without a participant.
            let participant = review.participant.as_ref().ok_or_else(deny)?;
            auth.verify(app, &p.owner, &review.terms.owner_epoch, review.terms.digest()?).await?;
            if !matches!(observe(app, &p.agent, &p.owner).await.status, PairStatus::Verified { .. }) {
                return Err(deny());
            }
            guards.push(participant.guard(app, self, review.terms.oauth_request).await?);
            self.consume_owner(app, &review.terms).await?;
        }
        review.proposed = Some(form.approve);
        self.finish(app, owner, headers, review, raw, guards).await
    }

    async fn finish(
        &self,
        app: &App,
        owner: &Credentials,
        headers: &HeaderMap,
        review: Review,
        raw: Bytes,
        guards: Vec<Cond>,
    ) -> XResult<()> {
        let host = self.host.consume_chat(app, review.terms.digest()?).await?;
        let id = oauth::device_cookie_id(headers).ok_or_else(deny)?;
        let (device, snapshot) = store::get_device_raw(app, &id).await.map_err(|_| deny())?.ok_or_else(deny)?;
        if device.id != id
            || !oauth::device_accounts(app, &device).await.iter().any(|(did, _)| did == &self.pilot.owner)
        {
            return Err(deny());
        }
        self.browser(app, owner, headers, &review).await?;
        self.store(app, guards, raw, &review, host).await?;
        if review.proposed == Some(true) {
            Self::seal(app, &id, snapshot, &review).await?;
            self.complete_owner(app, &review.terms, &id).await?;
        }
        Ok(())
    }

    // Only a completed owner proof plus the matching device seal and agent
    // proposal may be redeemed. Never issue from any individual partition.
    async fn complete_owner(&self, app: &App, t: &Terms, device: &str) -> XResult<()> {
        if !store::valid_device_id(device) {
            return Err(deny());
        }
        let name = format!("agent-access/v1/used/{}", hex::encode(t.digest()?));
        let guards = vec![server::auth_epoch_cond(&t.owner_epoch), Cond::eq(&name, Some(encode(&t.expires)?))];
        let ops = vec![Op::put(name, Some(encode(&("completed", t.expires, device))?))];
        if !t.current() || !app.private_cas(&self.pilot.owner, guards, ops).await?.applied {
            return Err(deny());
        }
        Ok(())
    }

    // The device-partition CAS records browser consent, serialized against
    // account sign-out. An interrupted or losing proposal cannot issue.
    // Pickup must present the device-bound receipt and recheck both epochs
    // and the stop barrier. A single seal per device bounds pending state.
    async fn seal(app: &App, id: &str, snapshot: Bytes, review: &Review) -> XResult<()> {
        let guards = vec![Cond::eq("oauth/dev", Some(snapshot))];
        let ops = vec![Op::put("agent-access/v1/chat-seal", Some(encode(review)?))];
        if !review.terms.current() || !app.private_cas(&format!("oauth:dev:{id}"), guards, ops).await?.applied {
            return Err(deny());
        }
        Ok(())
    }
}

/// The trusted account router supplies a per-request verifier, never a client
/// flag. Require fresh authentication for this owner, epoch and exact request.
/// Password verification is selected by the account adapter, never by a form field.
pub trait OwnerAuthentication {
    fn verify(
        &self,
        app: &App,
        owner: &str,
        epoch: &str,
        request: [u8; 32],
    ) -> impl std::future::Future<Output = XResult<()>> + Send;
}

pub struct Decision<'a> {
    pub csrf: &'a str,
    pub approve: bool,
}
/// Construct for one form submission only. Never derive Debug, trace the form,
/// serialize it or persist it. The account bucket is shared with normal sign-in.
/// Passkey and oauth_only owners are denied pending a compatible verifier.
pub struct PasswordApproval<'a> {
    pub digest: &'a str,
    pub password: &'a str,
    pub factor: Option<&'a str>,
}

impl OwnerAuthentication for PasswordApproval<'_> {
    async fn verify(&self, app: &App, owner: &str, epoch: &str, request: [u8; 32]) -> XResult<()> {
        if self.digest != hex::encode(request) || self.password.is_empty() {
            return Err(deny());
        }
        // A bypassed router must not turn the review into a password oracle.
        let limit = &crate::ratelimit::SIGN_IN_ACCOUNT;
        let policy = app.ratelimit.policy();
        let spec = policy.builtin(limit);
        if !app.ratelimit.enabled_by_flag
            || !policy.enabled
            || !spec.enabled
            || policy.limit_for_key(spec, owner).is_none()
        {
            return Err(deny());
        }
        app.ratelimit.consume_unbypassable(&[limit], owner, "agent:chat-approval", false)?;
        agent_legacy::fresh_account(app, owner, epoch, self.password, self.factor.filter(|s| !s.is_empty())).await
    }
}

fn render(t: &Terms, csrf: &str, digest: [u8; 32]) -> String {
    format!(
        r#"<p>Signed in as <strong>{}</strong></p><h1>Allow Chat access?</h1>
<p><strong>{}</strong> can list, read and send messages in all current and future rooms it belongs to. It cannot join or administer rooms.</p>
<p>Access lasts up to 90 days and expires after 30 idle days. You can revoke it sooner.</p>
<details class="raw"><summary>Check app and host</summary><p>Client: {}</p><p>Service: {}</p><p>Return address: {}</p><p>Host key SHA-256: <code>{}</code></p></details>
<form method="post"><input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="digest" value="{}">
<label>Confirm your account password <input type="password" name="password" autocomplete="current-password" required></label>
<label>Email code if required <input name="factor" autocomplete="one-time-code"></label>
<button type="submit" class="primary" name="decision" value="approve">Approve Chat access</button></form>
<form method="post"><input type="hidden" name="csrf" value="{csrf}"><button name="decision" value="deny">Deny request</button></form>"#,
        html_escape(&t.pilot.owner),
        html_escape(&t.pilot.agent),
        html_escape(&t.client),
        html_escape(&t.resource),
        html_escape(&t.redirect),
        hex::encode(t.pilot.host_spki_sha256),
        hex::encode(digest),
        csrf = html_escape(csrf)
    )
}

#[cfg(test)]
#[test]
fn chat_approval_golden_bytes() -> Result<(), String> {
    // Shared with the Chat host verifier. Preserve the exact signed bytes.
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../../tests/fixtures/chat-approval-v1.json")).unwrap();
    // Synthetic public bytes only. Recreate with Node generateKeyPairSync("ed25519")
    // .publicKey.export({type:"spki",format:"der"}).toString("base64url") and refresh both fixtures.
    let spki = URL_SAFE_NO_PAD.decode(fixture["spki"].as_str().unwrap()).unwrap();
    let pin = Sha256::digest(spki).into();
    let pilot = Pilot {
        owner: format!("did:plc:{}", "a".repeat(24)),
        agent: format!("did:plc:{}", "b".repeat(24)),
        host_spki_sha256: pin,
    };
    let terms = Terms {
        pilot,
        client: "https://chat.example/client".into(),
        resource: "https://chat.example/mcp".into(),
        redirect: "https://chat.example/callback".into(),
        policy: POLICY.into(),
        id: [1; 32],
        pickup: [2; 32],
        oauth_request: [3; 32],
        incarnation: [4; 32],
        owner_epoch: "owner-epoch".into(),
        agent_epoch: "agent-epoch".into(),
        created: 1_700_000_000,
        expires: 1_700_000_300,
    };
    let err = |e: XrpcError| e.message;
    let digest = terms.digest().map_err(err)?;
    let challenge = super::agent_host_proof::chat_fixture(&terms.pilot.owner, &terms.pilot.agent, pin, digest);
    assert_eq!(encode(&terms).map_err(err)?.as_ref(), fixture["terms"].as_str().unwrap().as_bytes());
    assert_eq!(challenge.as_ref(), fixture["challenge"].as_str().unwrap().as_bytes());
    assert_eq!(hex::encode(digest), fixture["digest"]);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_mounted_fixture::common::TestServer;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    #[tokio::test]
    async fn signed_phone_review_denies_cross_site_wrong_owner_and_replay() {
        let host = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let key: [u8; 32] = host.public_key().as_ref().try_into().unwrap();
        let pin = Sha256::digest(
            [&[0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00][..], &key].concat(),
        )
        .into();
        let pilot = Pilot {
            owner: "did:web:owner.example".into(),
            agent: "did:web:agent.example".into(),
            host_spki_sha256: pin,
        };
        let s = TestServer::spawn_lone(|c| {
            c.public_url = "https://pds.example".into();
            c.rate_limits_enabled = true;
            c.legacy_pilot = Some(pilot.clone());
            c.shards = 1;
            c.workers = 1;
        })
        .await;
        let app = &s.app;
        for did in [&pilot.owner, &pilot.agent] {
            let account = crate::state::Account {
                did: did.clone(),
                handle: did[8..].into(),
                password_hash: crate::state::hash_password("test-only").await,
                ..Default::default()
            };
            app.partition(did)
                .map_err(|e| e.message)
                .unwrap()
                .db
                .put(crate::state::account_key(did), serde_json::to_vec(&account).unwrap())
                .await
                .unwrap();
        }
        let owner = Credentials::Session { did: pilot.owner.clone() };
        let other = Credentials::Session { did: pilot.agent.clone() };
        let config = |receipt_pin_hex| PrivateProof {
            host_key: key,
            receipt_pin_hex,
            client: "https://chat.example/client".into(),
            resource: "https://chat.example".into(),
            redirect: "https://chat.example/return".into(),
        };
        assert!(config("invalid".into()).controller(app).is_err());
        assert!(config(hex::encode(pin)).controller(app).is_err());
        let controller = config(hex::encode([9; 32])).controller(app).map_err(|e| e.message).unwrap();
        let controller = std::sync::Arc::new(controller);
        let c = &controller;
        assert!(c.start(app, &owner, [1; 32], [2; 32]).await.is_err());
        crate::agent_session_fence::initialize(app, &pilot.owner, &pilot.agent).await.map_err(|e| e.message).unwrap();
        let receipt = encode(&serde_json::json!({"pilot":pilot})).map_err(|e| e.message).unwrap();
        app.private_cas(&pilot.agent, vec![], vec![Op::put(agent_legacy::KEY, Some(receipt))])
            .await
            .map_err(|e| e.message)
            .unwrap();
        // A lost review CAS must leave the host available for immediate retry.
        let stale = Cond::eq(SLOT, Some(Bytes::from_static(b"stale")));
        assert!(c
            .host
            .start_guarded(app, &owner, Purpose::ChatParticipant, [1; 32], vec![stale], vec![])
            .await
            .is_err());
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let root = format!("http://{}/private/chat", listener.local_addr().unwrap());
        let task = tokio::spawn(controller.clone().serve_private(app.clone(), listener));
        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        let (token, _) = server::create_session_tokens(app, &pilot.owner, None, false, None, None, None)
            .await
            .map_err(|e| e.message)
            .unwrap();
        let issue = |origin: &str| {
            let req = axum::http::Request::post("/account/chat/ticket")
                .header("authorization", format!("Bearer {token}"))
                .header("origin", origin)
                .header("cookie", "vlpds-device=dev-example")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    serde_json::json!({"pickup":B64.encode([1;32]),"oauth":B64.encode([2;32])}).to_string(),
                ))
                .unwrap();
            c.clone().review_routes().with_state(app.clone()).oneshot(req)
        };
        assert!(!issue(&c.issuer).await.unwrap().status().is_success());
        // Requests lacking a cookie still spend the IP budget before extraction.
        let limited = c
            .clone()
            .review_routes()
            .with_state(app.clone())
            .layer(axum::middleware::from_fn_with_state(app.ratelimit.clone(), crate::ratelimit::layer));
        let missing = || axum::http::Request::post("/account/chat/ticket").body(axum::body::Body::empty()).unwrap();
        for _ in 0..30 {
            let status = limited.clone().oneshot(missing()).await.unwrap().status();
            assert!(status.is_client_error() && status != StatusCode::TOO_MANY_REQUESTS);
        }
        let exhausted = limited.oneshot(missing()).await.unwrap();
        assert_eq!(exhausted.status(), StatusCode::TOO_MANY_REQUESTS);
        let fixed = axum::body::to_bytes(exhausted.into_body(), 1024).await.unwrap();
        let error: serde_json::Value = serde_json::from_slice(&fixed).unwrap();
        assert_eq!(error["error"], "RateLimitExceeded");
        assert!(app.get_private(&pilot.agent, ticket::KEY).await.map_err(|e| e.message).unwrap().is_none());
        let device = store::Device {
            id: "dev-example".into(),
            accounts: vec![store::DeviceAccount {
                did: pilot.owner.clone(),
                authenticated_at: crate::oauth::util::now_secs(),
                auth_epoch: server::auth_epoch(app, &pilot.owner).await.map_err(|e| e.message).unwrap(),
                auth_cred: None,
                app_handoff_until: 0,
            }],
            ..Default::default()
        };
        assert!(store::put_device(app, &device).await.is_ok());

        assert!(!issue("https://other.example").await.unwrap().status().is_success());
        assert!(c.mint_ticket(app, &other, [1; 32], [2; 32]).await.is_err());
        // The authenticated owner budget also holds without an IP middleware
        // context, including for a newly constructed controller.
        let set_budget = |v| app.private_cas(&pilot.owner, vec![], vec![Op::put(ticket::MINT_BUDGET, v)]);
        assert!(set_budget(None).await.map_err(|e| e.message).unwrap().applied);
        for _ in 0..12 {
            // A zero commitment cannot create a ticket but still costs an attempt.
            let err = c.mint_ticket(app, &owner, [0; 32], [4; 32]).await.unwrap_err();
            assert_eq!(err.status, deny().status);
        }
        let fresh = config(hex::encode([9; 32])).controller(app).map_err(|e| e.message).unwrap();
        let refused = fresh.mint_ticket(app, &owner, [3; 32], [4; 32]).await.unwrap_err();
        assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
        let exhausted = issue(&c.issuer).await.unwrap();
        assert_eq!(exhausted.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(axum::body::to_bytes(exhausted.into_body(), 1024).await.unwrap(), fixed);
        assert!(app.get_private(&pilot.agent, ticket::KEY).await.map_err(|e| e.message).unwrap().is_none());
        assert!(ticket::charge_budget(app, &pilot.agent, ticket::MINT_BUDGET).await.unwrap_or(false));
        assert!(set_budget(None).await.map_err(|e| e.message).unwrap().applied);
        let issued = issue(&c.issuer).await.unwrap();
        assert_eq!(issued.status(), StatusCode::OK);
        assert_eq!(issued.headers()[header::CACHE_CONTROL], "no-store");
        let packet: serde_json::Value =
            serde_json::from_slice(&axum::body::to_bytes(issued.into_body(), 1024).await.unwrap()).unwrap();
        let ticket = packet["ownerTicket"].as_str().unwrap();
        let secret = transport::bytes(ticket).map_err(|e| e.message).unwrap();
        let raw = app.get_private(&pilot.agent, ticket::KEY).await.map_err(|e| e.message).unwrap().unwrap();
        let stored: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(stored.as_object().unwrap().len(), 2);
        assert_ne!(stored["hash"], serde_json::json!(secret));
        assert!(!issue(&c.issuer).await.unwrap().status().is_success());
        assert!(c.reserve(app, secret, [3; 32], [2; 32]).await.is_err());
        assert!(c.reserve(app, secret, [1; 32], [3; 32]).await.is_err());
        let (_, mut changed) = c.proposal(app, [1; 32], [2; 32]).await.map_err(|e| e.message).unwrap();
        let epoch = changed.owner_epoch.clone();
        changed.owner_epoch.push('x');
        assert!(c.permit(app, secret, &changed).await.is_err());
        changed.owner_epoch = epoch;
        changed.incarnation[0] ^= 1;
        assert!(c.permit(app, secret, &changed).await.is_err());
        let start = || {
            http.post(format!("{root}/start"))
                .json(&serde_json::json!({"ownerTicket":ticket,"pickup":B64.encode([1;32]),"oauth":B64.encode([2;32])}))
        };
        assert!(!start().bearer_auth(&token).send().await.unwrap().status().is_success());
        let (first, second) = tokio::join!(start().send(), start().send());
        let (first, second) = (first.unwrap(), second.unwrap());
        assert_ne!(first.status().is_success(), second.status().is_success());
        let response = if first.status().is_success() { first } else { second };
        assert!(app.get_private(&pilot.agent, ticket::KEY).await.map_err(|e| e.message).unwrap().is_none());
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let packet: serde_json::Value = response.json().await.unwrap();
        let challenge = packet["challenge"].as_str().unwrap().as_bytes();
        let digest = B64.encode(Sha256::digest(packet["terms"].as_str().unwrap().as_bytes()));
        let prove = |digest: &str, sig: &[u8]| {
            http.post(format!("{root}/prove"))
                .header("x-forwarded-client-cert", B64.encode(key))
                .json(&serde_json::json!({"digest":digest,"signature":B64.encode(sig)}))
                .send()
        };
        let sig = host.sign(challenge);
        for header in ["x-forwarded-host", "x-forwarded-proto"] {
            let result = http
                .post(format!("{root}/prove"))
                .header(header, "spoof")
                .json(&serde_json::json!({"digest":digest,"signature":B64.encode(sig.as_ref())}))
                .send()
                .await
                .unwrap();
            assert_eq!(result.status(), StatusCode::BAD_REQUEST);
        }
        assert!(!prove(&digest, &key).await.unwrap().status().is_success());
        assert!(!prove(&digest, &[0; 64]).await.unwrap().status().is_success());
        assert!(!prove(&B64.encode([0; 32]), sig.as_ref()).await.unwrap().status().is_success());
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, "vlpds-device=dev-example".parse().unwrap());
        headers.insert(header::ORIGIN, "https://pds.example".parse().unwrap());
        assert!(c.page(app, &owner, &headers).await.is_err());
        assert!(c.verify_host(app, &key).await.is_err());
        assert_eq!(prove(&digest, sig.as_ref()).await.unwrap().status(), StatusCode::NO_CONTENT);
        assert!(!prove(&digest, sig.as_ref()).await.unwrap().status().is_success());
        for _ in 0..5 {
            assert_ne!(prove(&digest, &key).await.unwrap().status(), StatusCode::TOO_MANY_REQUESTS);
        }
        assert_eq!(prove(&digest, &key).await.unwrap().status(), StatusCode::TOO_MANY_REQUESTS);
        task.abort();
        assert!(c.page(app, &other, &headers).await.is_err());
        let page = c.page(app, &owner, &headers).await.map_err(|e| e.message).unwrap();
        assert_eq!(page.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(page.headers()[header::X_FRAME_OPTIONS], "DENY");
        let html = String::from_utf8(axum::body::to_bytes(page.into_body(), 32768).await.unwrap().to_vec()).unwrap();
        assert!(html.contains("current and future rooms"));
        let csrf = html.split("name=\"csrf\" value=\"").nth(1).unwrap().split('"').next().unwrap();
        let digest = html.split("name=\"digest\" value=\"").nth(1).unwrap().split('"').next().unwrap();
        let mut json_headers = headers.clone();
        json_headers.insert(header::ACCEPT, "application/json".parse().unwrap());
        assert!(c.page(app, &other, &json_headers).await.is_err());
        assert!(c
            .page(app, &owner, &HeaderMap::from_iter([(header::ACCEPT, "application/json".parse().unwrap())]))
            .await
            .is_err());
        let json = c.page(app, &owner, &json_headers).await.map_err(|e| e.message).unwrap();
        assert_eq!(json.headers()[header::CACHE_CONTROL], "no-store");
        let view: serde_json::Value =
            serde_json::from_slice(&axum::body::to_bytes(json.into_body(), 8192).await.unwrap()).unwrap();
        assert_eq!(view.as_object().unwrap().len(), 9);
        assert_eq!(view["owner"], pilot.owner);
        assert_eq!(view["agent"], pilot.agent);
        assert_eq!(view["policy"], POLICY);
        assert_eq!(view["csrf"], csrf);
        assert_eq!(view["digest"], digest);
        let auth = |password| PasswordApproval { digest, password, factor: None };
        let expected: [u8; 32] = hex::decode(digest).unwrap().try_into().unwrap();
        let epoch = server::auth_epoch(app, &pilot.owner).await.map_err(|e| e.message).unwrap();
        crate::ratelimit::test_request(async {
            let good = auth("test-only");
            assert!(good.verify(app, &pilot.owner, &epoch, [0; 32]).await.is_err());
            assert!(good.verify(app, &pilot.owner, &epoch, expected).await.is_ok());
            assert!(auth("wrong").verify(app, &pilot.owner, &epoch, expected).await.is_err());
        })
        .await;
        // Exercise the actual POST extractor, owner authentication and verifier.
        use tower::ServiceExt;
        use tracing::instrument::WithSubscriber;
        let capture = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        struct Sink(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Sink {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let sink = capture.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || Sink(sink.clone()))
            .finish();
        let router = c.clone().review_routes().with_state(app.clone());
        crate::ratelimit::test_request(async {
            tracing::info!("capture-active");
            for suffix in ["","&decision=deny"] {
                let mut req=axum::http::Request::post("/account/chat/review")
                    .body(axum::body::Body::from(format!("csrf={csrf}&digest={digest}&decision=approve&password=SYNTH-password&factor=SYNTH-factor{suffix}"))).unwrap();
                *req.headers_mut()=headers.clone();
                req.headers_mut().insert(header::AUTHORIZATION,format!("Bearer {token}").parse().unwrap());
                req.headers_mut().insert(header::CONTENT_TYPE,"application/x-www-form-urlencoded".parse().unwrap());
                let result=router.clone().oneshot(req).await.unwrap();
                assert_eq!(result.status(),StatusCode::FORBIDDEN);
                assert!(axum::body::to_bytes(result.into_body(),1024).await.unwrap().is_empty());
            }
        }.with_subscriber(subscriber)).await;
        let logs = String::from_utf8(capture.lock().unwrap().clone()).unwrap();
        assert!(logs.contains("capture-active"));
        for marker in ["SYNTH-password", "SYNTH-factor", csrf, digest, token.as_str()] {
            assert!(!logs.contains(marker), "credential in review traces");
        }
        let deny_form = || Decision { csrf, approve: false };
        let mut foreign = headers.clone();
        foreign.insert(header::ORIGIN, "https://other.example".parse().unwrap());
        assert!(c.decide(app, &owner, &foreign, deny_form(), &auth("")).await.is_err());
        assert!(c.decide(app, &owner, &headers, Decision { csrf: "invalid", ..deny_form() }, &auth("")).await.is_err());
        crate::ratelimit::test_request(async {
            for password in ["wrong", "test-only"] {
                assert!(c
                    .decide(app, &owner, &headers, Decision { approve: true, ..deny_form() }, &auth(password))
                    .await
                    .is_err());
            }
        })
        .await;
        let deny_auth = auth("");
        let (a, b) = tokio::join!(
            c.decide(app, &owner, &headers, deny_form(), &deny_auth),
            c.decide(app, &owner, &headers, deny_form(), &deny_auth)
        );
        assert_ne!(a.is_ok(), b.is_ok());
        assert!(c.page(app, &owner, &headers).await.is_err());
        assert!(c.decide(app, &owner, &headers, deny_form(), &auth("")).await.is_err());
        assert!(app
            .get_private(&pilot.agent, "agent-access/v1/host-request")
            .await
            .map_err(|e| e.message)
            .unwrap()
            .is_none());
        app.private_cas(&pilot.agent, vec![], vec![Op::put(SLOT, None)]).await.map_err(|e| e.message).unwrap();
        assert!(c.reserve(app, secret, [1; 32], [2; 32]).await.is_err());
        let challenge = c.start(app, &owner, [3; 32], [4; 32]).await.map_err(|e| e.message).unwrap();
        c.verify_host(app, host.sign(&challenge).as_ref()).await.map_err(|e| e.message).unwrap();
        let (mut next, raw, guards) = c.load(app).await.map_err(|e| e.message).unwrap();
        c.consume_owner(app, &next.terms).await.map_err(|e| e.message).unwrap();
        assert!(c.consume_owner(app, &next.terms).await.is_err());
        next.proposed = Some(true);
        let (_, snapshot) = store::get_device_raw(app, &device.id).await.unwrap().unwrap();
        let mut signed_out = device.clone();
        signed_out.accounts.clear();
        assert!(store::put_device(app, &signed_out).await.is_ok());
        assert!(Controller::seal(app, &device.id, snapshot, &next).await.is_err());
        assert!(c.finish(app, &owner, &headers, next, raw.clone(), guards).await.is_err());
        assert!(store::put_device(app, &device).await.is_ok());
        let (mut next, raw, guards) = c.load(app).await.map_err(|e| e.message).unwrap();
        app.private_cas(&pilot.owner, vec![], vec![server::new_auth_epoch_op()]).await.map_err(|e| e.message).unwrap();
        assert!(c.complete_owner(app, &next.terms, &device.id).await.is_err());
        next.proposed = Some(true);
        assert!(c.finish(app, &owner, &headers, next, raw.clone(), guards).await.is_err());
        assert_eq!(app.get_private(&pilot.agent, SLOT).await.map_err(|e| e.message).unwrap(), Some(raw));
        let mut renewed = device.clone();
        renewed.accounts[0].auth_epoch = server::auth_epoch(app, &pilot.owner).await.map_err(|e| e.message).unwrap();
        assert!(store::put_device(app, &renewed).await.is_ok());
        let csrf = c.control_csrf(app, &owner, &headers, Control::Stop).await.map_err(|e| e.message).unwrap();
        assert!(c.control(app, &other, &headers, Control::Stop, &csrf).await.is_err());
        assert!(c.control(app, &owner, &foreign, Control::Stop, &csrf).await.is_err());
        assert!(c.control(app, &owner, &headers, Control::Disconnect(1), &csrf).await.is_err());
        assert!(c.receipts(app, &owner).await.is_err());
        assert!(c.receipts(app, &other).await.is_ok());
        let (fresh, _) = server::create_session_tokens(app, &pilot.owner, None, false, None, None, None)
            .await
            .map_err(|e| e.message)
            .unwrap();
        let control = |path: &str, origin: &str, post: bool| {
            let req = axum::http::Request::builder()
                .method(if post { "POST" } else { "GET" })
                .uri(format!("/account/chat/{path}"))
                .header(header::AUTHORIZATION, format!("Bearer {fresh}"))
                .header(header::COOKIE, "vlpds-device=dev-example")
                .header(header::ORIGIN, origin)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(axum::body::Body::from(if post { format!("csrf={csrf}") } else { String::new() }))
                .unwrap();
            c.clone().review_routes().with_state(app.clone()).oneshot(req)
        };
        for path in ["control/stop", "control/00000000000000000000000000000001"] {
            let page = control(path, &c.issuer, false).await.unwrap();
            assert_eq!(page.status(), StatusCode::OK);
            assert_eq!(page.headers()[header::CACHE_CONTROL], "private, no-store");
        }
        assert!(!control("receipts", &c.issuer, false).await.unwrap().status().is_success());
        for path in ["control/1", "control/00000000000000000000000000000001", "control/STOP"] {
            assert!(!control(path, &c.issuer, true).await.unwrap().status().is_success());
        }
        assert!(!control("control/stop", "https://other.example", true).await.unwrap().status().is_success());
        assert!(c.receipts(app, &other).await.is_ok());
        assert_eq!(control("control/stop", &c.issuer, true).await.unwrap().status(), StatusCode::OK);
        assert!(c.control(app, &owner, &headers, Control::Stop, &csrf).await.is_ok());
        assert!(c.control(app, &owner, &headers, Control::Stop, &csrf).await.is_ok());
        assert!(c.receipts(app, &other).await.is_err());
        assert!(crate::agent_session_fence::login_guard(app, &pilot.agent).await.is_err());
        crate::agent_session_fence::stop(app, &owner, &pilot.agent).await.map_err(|e| e.message).unwrap();
        assert!(c.page(app, &owner, &headers).await.is_err());
        for _ in 0..100 {
            let _ = app.ratelimit.consume_unbypassable(
                &[&crate::ratelimit::SIGN_IN_ACCOUNT],
                &pilot.owner,
                "agent:chat-approval",
                false,
            );
        }
        let error = crate::ratelimit::test_request(auth("test-only").verify(app, &pilot.owner, &epoch, expected))
            .await
            .unwrap_err();
        assert_eq!(error.status, StatusCode::TOO_MANY_REQUESTS);
        crate::server::shutdown(app).await;
    }
}

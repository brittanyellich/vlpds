//! A single short-lived, hash-only owner ticket per configured agent.
//! The bridge never supplies a principal or receives a full session.
use super::super::authn::Auth;
use super::*;
use axum::{
    extract::{rejection::JsonRejection, State},
    response::IntoResponse,
    Extension, Json,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use std::sync::Arc;

pub(super) const KEY: &str = "agent-access/v1/chat-start-ticket";
const TTL: u64 = 90;
pub(super) const MINT_BUDGET: &str = "agent-access/v1/chat-ticket-mint";

// A rolling minute per partition and operation. Never fall back to a
// process-local counter on contention, invalid data or clock rollback.
pub(super) async fn charge_budget(app: &App, did: &str, name: &str) -> XResult<bool> {
    for _ in 0..4 {
        let prior = app.get_private(did, name).await?;
        let now = server::now_secs();
        let mut attempts: Vec<u64> =
            prior.as_deref().map(serde_json::from_slice).transpose().map_err(|_| deny())?.unwrap_or_default();
        if attempts.iter().any(|at| *at > now) {
            return Err(deny());
        }
        attempts.retain(|at| now - *at < 60);
        if attempts.len() >= 12 {
            return Ok(false);
        }
        attempts.push(now);
        if app
            .private_cas(did, vec![Cond::eq(name, prior)], vec![Op::put(name, Some(encode(&attempts)?))])
            .await?
            .applied
        {
            return Ok(true);
        }
    }
    Err(deny())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    created: u64,
    hash: [u8; 32],
}

impl Stored {
    fn current(&self, now: u64) -> bool {
        now.checked_sub(self.created).is_some_and(|age| age < TTL)
    }
}

// Only reservation can construct this permit. The host writer must
// consume the exact stored bytes in its own challenge transaction.
pub(in crate::xrpc) struct Permit {
    pilot: Pilot,
    owner_epoch: String,
    raw: Bytes,
    stored: Stored,
}
impl Permit {
    pub(in crate::xrpc) async fn consume(self, app: &App, owner: &str, agent: &str) -> XResult<(Cond, Op)> {
        // The owner partition cannot join the agent CAS. Re-read immediately
        // before reservation and check again at decision and pickup.
        if server::auth_epoch(app, owner).await? != self.owner_epoch
            || self.pilot.owner != owner
            || self.pilot.agent != agent
            || !self.stored.current(server::now_secs())
        {
            return Err(deny());
        }
        Ok((Cond::eq(KEY, Some(self.raw)), Op::put(KEY, None)))
    }
}

impl Controller {
    fn ticket_hash(&self, secret: [u8; 32], created: u64, t: &Terms) -> XResult<[u8; 32]> {
        Ok(Sha256::digest(encode(&(
            "chat-start-ticket/v1",
            secret,
            created,
            &self.issuer,
            &t.pilot,
            &t.client,
            &t.resource,
            &t.redirect,
            &t.policy,
            t.pickup,
            t.oauth_request,
            t.incarnation,
            &t.owner_epoch,
            &t.agent_epoch,
        ))?)
        .into())
    }

    pub(super) async fn mint_ticket(
        &self,
        app: &App,
        owner: &Credentials,
        pickup: [u8; 32],
        oauth: [u8; 32],
    ) -> XResult<[u8; 32]> {
        if active_owner(app, owner).await? != self.pilot.owner {
            return Err(deny());
        }
        // Charge every authenticated mint attempt, even if a ticket is pending.
        // The owner partition is shared across devices, agents and peers.
        if !charge_budget(app, &self.pilot.owner, MINT_BUDGET).await? {
            return Err(crate::ratelimit::exceeded_error());
        }
        let (mut guards, t) = self.proposal(app, pickup, oauth).await?;
        let prior = app.get_private(&self.pilot.agent, KEY).await?;
        if let Some(raw) = &prior {
            let old: Stored = serde_json::from_slice(raw).map_err(|_| deny())?;
            if old.current(server::now_secs()) || old.created > server::now_secs() {
                return Err(deny());
            }
        }
        let secret = rand::random();
        let stored = Stored { created: t.created, hash: self.ticket_hash(secret, t.created, &t)? };
        guards.push(Cond::eq(KEY, prior));
        if !app.private_cas(&self.pilot.agent, guards, vec![Op::put(KEY, Some(encode(&stored)?))]).await?.applied {
            return Err(deny());
        }
        Ok(secret)
    }
    pub(super) async fn permit(&self, app: &App, secret: [u8; 32], t: &Terms) -> XResult<Permit> {
        let raw = app.get_private(&self.pilot.agent, KEY).await?.ok_or_else(deny)?;
        let stored: Stored = serde_json::from_slice(&raw).map_err(|_| deny())?;
        if stored.hash != self.ticket_hash(secret, stored.created, t)?
            || internal::account_anywhere(app, &self.pilot.owner).await?.status.is_some()
        {
            return Err(deny());
        }
        Ok(Permit { owner_epoch: t.owner_epoch.clone(), pilot: self.pilot.clone(), raw, stored })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Mint {
    pickup: String,
    oauth: String,
}

pub(super) async fn issue(
    State(app): State<Arc<App>>,
    Extension(c): Extension<Arc<Controller>>,
    Auth(owner): Auth,
    headers: HeaderMap,
    body: Result<Json<Mint>, JsonRejection>,
) -> XResult<Response> {
    if headers.get(header::ORIGIN).and_then(|s| s.to_str().ok()) != Some(c.issuer.as_str())
        || headers.get("sec-fetch-site").is_some_and(|s| s != "same-origin")
        || !headers.get(header::AUTHORIZATION).is_some_and(|v| v.as_bytes().starts_with(b"Bearer "))
    {
        return Err(deny());
    }
    let Json(body) = body.map_err(|_| deny())?;
    let device = oauth::device_cookie_id(&headers).ok_or_else(deny)?;
    let row = store::get_device(&app, &device).await.map_err(|_| deny())?.ok_or_else(deny)?;
    if row.id != device || !oauth::device_accounts(&app, &row).await.iter().any(|(did, _)| did == &c.pilot.owner) {
        return Err(deny());
    }
    let value = c.mint_ticket(&app, &owner, transport::bytes(&body.pickup)?, transport::bytes(&body.oauth)?).await?;
    Ok((
        [(header::CACHE_CONTROL, "no-store"), (header::PRAGMA, "no-cache")],
        Json(serde_json::json!({"ownerTicket":B64.encode(value)})),
    )
        .into_response())
}

#[cfg(test)]
#[test]
fn ticket_window_excludes_future_and_exact_deadline() {
    let stored = Stored { created: 100, hash: [0; 32] };
    assert!(!stored.current(99));
    assert!(stored.current(100));
    assert!(stored.current(189));
    assert!(!stored.current(190));
}

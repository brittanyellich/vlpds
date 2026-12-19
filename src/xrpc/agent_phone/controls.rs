//! Private handlers only. The account router supplies authenticated credentials.
use super::*;
use crate::{
    agent_app_receipts::{agent_receipt, ChatEvent, Outcome},
    agent_session_fence as fence, state,
};
use axum::response::IntoResponse;

pub(crate) const EVENTS: &str = "agent-access/v1/receipts/";
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Event {
    pub(crate) agent: String,
    pub(crate) at: u64,
    outcome: Outcome,
}
pub(super) fn event(agent: &str, outcome: Outcome) -> XResult<Op> {
    let at = server::now_secs();
    let key = format!("{EVENTS}{:016x}-{:032x}", !at, rand::random::<u128>());
    Ok(Op::put(key, Some(encode(&Event { agent: agent.into(), at, outcome })?)))
}

#[derive(Clone, Copy)]
pub enum Control {
    Stop,
    Disconnect(u128),
}

impl Controller {
    pub(super) async fn control_csrf(
        &self,
        app: &App,
        owner: &Credentials,
        headers: &HeaderMap,
        action: Control,
    ) -> XResult<String> {
        let p = &self.pilot;
        if app.config.legacy_pilot.as_ref() != Some(p) || active_owner(app, owner).await? != p.owner {
            return Err(deny());
        }
        let id = oauth::device_cookie_id(headers).ok_or_else(deny)?;
        let device = store::get_device(app, &id).await.map_err(|_| deny())?.ok_or_else(deny)?;
        if device.id != id || !oauth::device_accounts(app, &device).await.iter().any(|(did, _)| did == &p.owner) {
            return Err(deny());
        }
        let purpose = match action {
            Control::Stop => "stop".into(),
            Control::Disconnect(id) => format!("disconnect-{id:032x}"),
        };
        Ok(oauth::device_csrf(
            app,
            &id,
            &format!("agent-control:{}:{purpose}", hex::encode(Sha256::digest(encode(p)?))),
        ))
    }

    pub async fn control_page(
        &self,
        app: &App,
        owner: &Credentials,
        headers: &HeaderMap,
        action: Control,
    ) -> XResult<Response> {
        let csrf = self.control_csrf(app, owner, headers, action).await?;
        let label = match action {
            Control::Stop => "Stop all agent access".to_string(),
            Control::Disconnect(id) => format!("Disconnect Chat {id:032x}"),
        };
        let body = format!(
            r#"<h1>{label}</h1><p>{}</p><form method="post"><input type="hidden" name="csrf" value="{}"><button type="submit">{label}</button></form>"#,
            html_escape(&self.pilot.agent),
            html_escape(&csrf)
        );
        Ok(oauth::html(
            app,
            StatusCode::OK,
            crate::oauth::ui::page(&oauth::brand(app), "Manage access", &body),
            &[],
            None,
        ))
    }

    /// Same-origin POST only. Revocation must remain possible after unlink.
    pub async fn control(
        &self,
        app: &App,
        owner: &Credentials,
        headers: &HeaderMap,
        action: Control,
        csrf: &str,
    ) -> XResult<()> {
        if headers.get(header::ORIGIN).and_then(|h| h.to_str().ok()) != Some(self.issuer.as_str())
            || headers.get("sec-fetch-site").is_some_and(|h| h != "same-origin")
            || self.control_csrf(app, owner, headers, action).await? != csrf
        {
            return Err(deny());
        }
        match action {
            Control::Stop => {
                let agent = &self.pilot.agent;
                fence::stop(app, owner, agent).await?;
                // Always retry both cleanups, even after a partial failure.
                let legacy = server::revoke_all_sessions(app, agent).await;
                let oauth = store::revoke_all_sessions(app, agent).await;
                legacy?;
                oauth.map_err(|_| deny())?;
                Ok(())
            }
            Control::Disconnect(id) => self.disconnect(app, id).await,
        }
    }

    /// Return only the latest private events in the authenticated agent partition.
    pub async fn receipts(&self, app: &App, auth: &Credentials) -> XResult<Response> {
        let agent = active_owner(app, auth).await?;
        if agent != self.pilot.agent || app.config.legacy_pilot.as_ref() != Some(&self.pilot) {
            return Err(deny());
        }
        let (guard, _) = review_barrier(app, &agent, &self.pilot.owner).await?;
        let prefix = state::private_key(&agent, EVENTS);
        let hi = vlsync_store::keys::prefix_end(&prefix);
        let mut scan = app
            .partition(&agent)?
            .db
            .scan_with_options(prefix..hi, &Default::default())
            .await
            .map_err(XrpcError::from_err)?;
        let now = server::now_secs();
        let mut receipts = Vec::new();
        for _ in 0..64 {
            let Some(kv) = scan.next().await.map_err(XrpcError::from_err)? else { break };
            let Ok(row) = serde_json::from_slice::<Event>(&kv.value) else { continue };
            let entry = ChatEvent { agent_did: &row.agent, recorded_at: row.at, outcome: row.outcome };
            if let Some(receipt) = agent_receipt(auth, &entry, now) {
                receipts.push(receipt);
            }
        }
        if !app.private_cas(&agent, vec![guard], vec![]).await?.applied {
            return Err(deny());
        }
        Ok(([(header::CACHE_CONTROL, "private, no-store")], axum::Json(receipts)).into_response())
    }
}

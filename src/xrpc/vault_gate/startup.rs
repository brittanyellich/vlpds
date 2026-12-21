//! One operator-selected card. Never put raw configuration or endpoint values in errors.
use super::{Alert, Gate};
use serde::Deserialize;
use tokio::sync::mpsc;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Card {
    agent: String,
    owner: String,
    skey: String,
    client: String,
}

fn plc(v: &str) -> bool {
    v.strip_prefix("did:plc:")
        .is_some_and(|s| s.len() == 24 && s.bytes().all(|c| c.is_ascii_lowercase() || matches!(c, b'2'..=b'7')))
}

fn parse(feature: &str, raw: &str, key: &str, private_alert: mpsc::Sender<Alert>) -> Option<Gate> {
    let expected = if cfg!(feature = "mcp-vault-page") { "mcp-vault-page" } else { "mcp-vault-list" };
    if feature != expected || raw.len() > 4096 || key.len() != 64 {
        return None;
    }
    let Card { agent, owner, skey, client } = serde_json::from_str(raw).ok()?;
    if !plc(&agent)
        || !plc(&owner)
        || agent == owner
        || !(1..=128).contains(&skey.len())
        || !skey.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
    {
        return None;
    }
    let mut audit_key = [0u8; 32];
    hex::decode_to_slice(key, &mut audit_key).ok()?;
    if audit_key == [0; 32] {
        return None;
    }
    let gate = Gate { agent, owner, skey, client, audit_key, private_alert };
    crate::oauth::client::vault_loopback(&gate.client, &gate.scope()).then_some(gate)
}

use crate::xrpc::{
    server::{mail_permit, Mail},
    App,
};
use std::sync::Arc;

pub fn from_environment() -> Option<(Arc<Gate>, mpsc::Receiver<Alert>)> {
    let get = |k| std::env::var(k).ok();
    let (tx, rx) = mpsc::channel(32);
    let gate =
        parse(&get("VLPDS_MCP_VAULT_FEATURE")?, &get("VLPDS_MCP_VAULT_CARD")?, &get("VLPDS_MCP_VAULT_AUDIT_KEY")?, tx)?;
    Some((Arc::new(gate), rx))
}

async fn recipient(app: &App) -> Option<String> {
    app.config.mailer.as_ref()?;
    let gate = app.config.vault_gate.as_ref()?;
    let account = app.account(&gate.owner).await.ok()?;
    if account.did != gate.owner || account.status.is_some() || !account.email_confirmed {
        return None;
    }
    let to = account.email?;
    to.parse::<lettre::Address>().ok()?;
    Some(to)
}

#[derive(Default, Copy, Clone)]
pub(super) struct Window {
    next: i64,
    repeats: u64,
}
impl Window {
    fn take(&mut self, now: i64) -> Option<u64> {
        if now < self.next {
            self.repeats = self.repeats.saturating_add(1);
            return None;
        }
        self.next = now + 3600;
        Some(std::mem::take(&mut self.repeats))
    }
}

fn render(to: String, event: Alert, now: chrono::DateTime<chrono::Utc>, repeats: u64) -> Mail {
    let minute = now.format("%Y-%m-%d %H:%M UTC");
    Mail {
        to,
        subject: format!("Vault read alert: {}", event.name()),
        body: format!("{} at {minute}. Earlier repeats: {repeats}. Check the private audit.", event.name()),
        purpose: crate::mail::VAULT_PURPOSE.into(),
        did: None,
        html: None,
        token: None,
        sent_at: now.format("%Y-%m-%dT%H:%M:00Z").to_string(),
    }
}

pub(super) async fn deliver(app: &App, event: Alert, windows: &mut [Window; 4]) -> Option<()> {
    let now = chrono::Utc::now();
    let repeats = windows[event as usize].take(now.timestamp())?;
    let to = recipient(app).await?;
    let _permit = mail_permit(app, None, &to, crate::mail::VAULT_PURPOSE, false).await.ok()?;
    app.config.mailer.as_ref()?.send(&render(to, event, now, repeats));
    Some(())
}

pub async fn start(app: &Arc<App>, mut rx: mpsc::Receiver<Alert>) -> anyhow::Result<()> {
    anyhow::ensure!(recipient(app).await.is_some(), "vault alert delivery unavailable");
    let weak = Arc::downgrade(app);
    tokio::spawn(async move {
        let mut windows = [Window::default(); 4];
        while let Some(event) = rx.recv().await {
            let Some(app) = weak.upgrade() else { break };
            if deliver(&app, event, &mut windows).await.is_none() {
                super::dropped();
            }
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oauth::util::form_encode_component as enc;
    use serde_json::json;
    #[test]
    fn exact_card_only() {
        let (tx, _rx) = mpsc::channel(1);
        let owner = format!("did:plc:{}", "b".repeat(24));
        let agent = format!("did:plc:{}", "a".repeat(24));
        let feature = if cfg!(feature = "mcp-vault-page") { "mcp-vault-page" } else { "mcp-vault-list" };
        let key = "ab".repeat(32);
        let scope = format!("atproto space:ink.fieldnotes.vault?authority={owner}&skey=demo&action=read");
        let client =
            format!("http://localhost?scope={}&redirect_uri={}", enc(&scope), enc("http://127.0.0.1:10485/callback"));
        let card = json!({"agent":agent,"owner":owner,"skey":"demo","client":client});
        let valid = |f: &str, c: &serde_json::Value, k: &str| parse(f, &c.to_string(), k, tx.clone()).is_some();
        assert!(valid(feature, &card, &key));
        assert!(!valid("base", &card, &key));
        for bad in ["", "bad", &"00".repeat(32)] {
            assert!(!valid(feature, &card, bad));
        }
        for (field, bad) in [
            ("agent", owner),
            ("owner", "self".into()),
            ("skey", "*".into()),
            ("skey", "other".into()),
            ("extra", "x".into()),
            ("client", client.replace("read", "update")),
            ("client", client.replace("127.0.0.1", "127.0.0.2")),
            ("client", format!("{client}&redirect_uri=http://127.0.0.1:1234/callback")),
        ] {
            let mut changed = card.clone();
            changed[field] = json!(bad);
            assert!(!valid(feature, &changed, &key));
        }
    }

    #[test]
    fn independent_fixed_mail_and_hourly_coalescing() {
        let mut windows = [Window::default(); 4];
        let now = chrono::DateTime::from_timestamp(1767225659, 0).unwrap();
        for (event, label) in [
            (Alert::Denied, "Denied"),
            (Alert::NetworkChanged, "NetworkChanged"),
            (Alert::AuditFailure, "AuditFailure"),
            (Alert::AdmissionLimit, "AdmissionLimit"),
        ] {
            let w = &mut windows[event as usize];
            assert_eq!(w.take(100), Some(0));
            assert_eq!(w.take(101), None);
            assert_eq!(w.take(3699), None);
            let repeats = w.take(3700).unwrap();
            let m = render("owner@example.test".into(), event, now, repeats);
            assert_eq!(m.subject, format!("Vault read alert: {label}"));
            assert_eq!(
                m.body,
                format!("{label} at 2026-01-01 00:00 UTC. Earlier repeats: 2. Check the private audit.")
            );
            assert!(m.html.is_none() && m.token.is_none() && m.did.is_none());
            for value in ["did:plc:", "192.0.2.1", "private-skey", "https://"] {
                assert!(!serde_json::to_string(&m).unwrap().contains(value));
            }
            assert_eq!(w.take(7300), Some(0));
        }
    }
    #[tokio::test]
    async fn verified_owner_only_at_start_and_delivery() {
        use crate::{mail::SharedMailer, state, xrpc::server::Mailer};
        struct Capture(mpsc::Sender<Mail>);
        impl Mailer for Capture {
            fn send(&self, mail: &Mail) {
                self.0.try_send(mail.clone()).unwrap();
            }
        }
        let (tx, rx) = mpsc::channel(8);
        let (out, mut received) = mpsc::channel(8);
        let gate = Arc::new(Gate {
            agent: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa".into(),
            owner: "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb".into(),
            skey: "private-skey".into(),
            client: "http://localhost".into(),
            audit_key: [1; 32],
            private_alert: tx.clone(),
        });
        let app = crate::server::build(crate::server::Config {
            vault_gate: Some(gate.clone()),
            mailer: Some(SharedMailer(Arc::new(Capture(out)))),
            mcp_read_did: Some(gate.agent.clone()),
            spaces: true,
            dev_mode: false,
            public_url: "https://pds.example".into(),
            ..Default::default()
        })
        .await
        .unwrap();
        let db = &app.partition(&gate.owner).ok().unwrap().db;
        let put = |email: &str, verified| {
            let a = state::Account {
                did: gate.owner.clone(),
                email: Some(email.into()),
                email_confirmed: verified,
                ..Default::default()
            };
            db.put(state::account_key(&gate.owner), serde_json::to_vec(&a).unwrap())
        };
        put("old@example.test", false).await.unwrap();
        assert!(start(&app, mpsc::channel(1).1).await.is_err());
        put("old@example.test", true).await.unwrap();
        start(&app, rx).await.unwrap();
        put("new@example.test", true).await.unwrap();
        for event in [Alert::Denied, Alert::Denied, Alert::AuditFailure, Alert::AdmissionLimit, Alert::NetworkChanged] {
            super::super::alert(&tx, event);
        }
        for label in ["Denied", "AuditFailure", "AdmissionLimit", "NetworkChanged"] {
            let m = tokio::time::timeout(std::time::Duration::from_secs(5), received.recv()).await.unwrap().unwrap();
            assert_eq!(m.to, "new@example.test");
            assert_eq!(m.subject, format!("Vault read alert: {label}"));
            assert_eq!(m.purpose, "vault_read_alert");
            for secret in [&gate.agent, &gate.owner, &gate.skey] {
                assert!(!serde_json::to_string(&m).unwrap().contains(secret));
            }
        }
        put("new@example.test", false).await.unwrap();
        assert!(deliver(&app, Alert::Denied, &mut Default::default()).await.is_none());
        assert!(received.try_recv().is_err());
    }
}

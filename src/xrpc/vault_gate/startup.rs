//! Runtime pair approvals. No per-reader deployment inputs.
use super::{Alert, Gate};
use crate::xrpc::{server::Mail, App};
use std::sync::Arc;
use tokio::sync::mpsc;

pub fn from_environment() -> Option<(Arc<Gate>, mpsc::Receiver<(String, Alert)>)> {
    let get = |k| std::env::var(k).ok();
    let (tx, rx) = mpsc::channel(32);
    let expected = if cfg!(feature = "mcp-vault-page") { "mcp-vault-page" } else { "mcp-vault-list" };
    if get("VLPDS_MCP_VAULT_FEATURE")? != expected {
        return None;
    }
    let mut audit_key = [0; 32];
    hex::decode_to_slice(get("VLPDS_MCP_VAULT_AUDIT_KEY")?, &mut audit_key).ok()?;
    if audit_key == [0; 32] {
        return None;
    }
    let allowed: Vec<String> = get("VLPDS_MCP_VAULT_AGENTS")?.split(',').map(String::from).collect();
    if allowed.len() > 128 || !allowed.iter().all(|a| super::pairs::plc(a)) {
        return None;
    }
    let gate = Gate {
        allowed: allowed.into(),
        agent: String::new(),
        owner: String::new(),
        skey: String::new(),
        client: String::new(),
        audit_key,
        private_alert: tx,
    };
    Some((Arc::new(gate), rx))
}

pub(super) async fn owner_email(app: &App, owner: &str) -> Option<String> {
    let account = app.account(owner).await.ok()?;
    if account.did != owner || account.status.is_some() || !account.email_confirmed {
        return None;
    }
    let to = account.email?;
    to.parse::<lettre::Address>().ok()?;
    Some(to)
}

use std::{sync::Weak, time::Duration};
use tokio::sync::{oneshot, watch};

fn render(to: String, event: Alert, now: chrono::DateTime<chrono::Utc>, count: u64) -> Mail {
    let minute = now.format("%Y-%m-%d %H:%M UTC");
    Mail {
        to,
        subject: format!("Vault read alert: {}", event.name()),
        body: format!("{} at {minute}. Events: {count}. Check the private audit.", event.name()),
        purpose: crate::mail::VAULT_PURPOSE.into(),
        did: None,
        html: None,
        token: None,
        sent_at: now.format("%Y-%m-%dT%H:%M:00Z").to_string(),
    }
}

// One bounded batch per category. Keep the recipient ceilings but reserve
// independent capacity from ordinary node/cluster mail. No request waits here.
pub(super) async fn deliver(app: &App, owner: &str, event: Alert, count: u64) -> bool {
    use crate::ratelimit::{MAIL_RECIPIENT_DAY, MAIL_RECIPIENT_HOUR};
    let attempt = async {
        let to = owner_email(app, owner).await?;
        let bucket = format!("vault_read_alert:{}:{}", owner, event.name());
        app.ratelimit
            .consume_unbypassable(&[&MAIL_RECIPIENT_DAY, &MAIL_RECIPIENT_HOUR], &bucket, "mail:vault_read_alert", false)
            .ok()?;
        let (tx, rx) = oneshot::channel();
        app.config.mailer.as_ref()?.send_alert(&render(to, event, chrono::Utc::now(), count), tx);
        rx.await.ok()
    };
    if attempt.await.is_some() {
        true
    } else {
        super::dropped();
        false
    }
}

const HOUR: Duration = Duration::from_secs(3600);
const RETRIES: [Duration; 2] = [Duration::from_secs(5), Duration::from_secs(30)];
// A watch counter coalesces arrivals during delivery and the cooldown.
// Mark only the snapshot included in this batch seen. A pending change
// wakes this task at the deadline even if no later event arrives.
async fn drain(
    app: Weak<App>,
    owner: String,
    event: Alert,
    mut rx: watch::Receiver<u64>,
    hour: Duration,
    retries: [Duration; 2],
) {
    let mut seen = 0u64;
    while rx.changed().await.is_ok() {
        let total = *rx.borrow_and_update();
        let count = total.wrapping_sub(seen);
        seen = total;
        let mut delays = retries.into_iter();
        loop {
            let Some(server) = app.upgrade() else { return };
            let sent = deliver(&server, &owner, event, count).await;
            drop(server);
            if sent {
                tokio::time::sleep(hour).await;
                break;
            }
            let Some(wait) = delays.next() else {
                // Terminate the failed batch. Bound sustained failures too.
                tokio::time::sleep(Duration::from_secs(60)).await;
                break;
            };
            tokio::time::sleep(wait).await;
        }
    }
}

pub async fn start(app: &Arc<App>, mut rx: mpsc::Receiver<(String, Alert)>) -> anyhow::Result<()> {
    let gate = app.config.vault_gate.as_ref().ok_or_else(|| anyhow::anyhow!("missing vault service"))?;
    anyhow::ensure!(
        app.config.mailer.is_some() && (gate.owner.is_empty() || owner_email(app, &gate.owner).await.is_some()),
        "vault alert delivery unavailable"
    );
    let weak = Arc::downgrade(app);
    tokio::spawn(async move {
        let mut channels = std::collections::HashMap::new();
        while let Some((owner, event)) = rx.recv().await {
            let key = (owner.clone(), event as usize);
            if !channels.contains_key(&key) && channels.len() >= 1024 {
                super::dropped();
                continue;
            }
            let sender = channels.entry(key).or_insert_with(|| {
                let (tx, pending) = watch::channel(0u64);
                tokio::spawn(drain(weak.clone(), owner, event, pending, HOUR, RETRIES));
                tx
            });
            if sender.is_closed() {
                super::dropped();
                continue;
            }
            sender.send_modify(|n| *n = n.wrapping_add(1));
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fixed_mail() {
        let now = chrono::DateTime::from_timestamp(1767225659, 0).unwrap();
        for (event, label) in [
            (Alert::Denied, "Denied"),
            (Alert::NetworkChanged, "NetworkChanged"),
            (Alert::AuditFailure, "AuditFailure"),
            (Alert::AdmissionLimit, "AdmissionLimit"),
        ] {
            let m = render("owner@example.test".into(), event, now, 2);
            assert_eq!(m.subject, format!("Vault read alert: {label}"));
            assert_eq!(m.body, format!("{label} at 2026-01-01 00:00 UTC. Events: 2. Check the private audit."));
            assert!(m.html.is_none() && m.token.is_none() && m.did.is_none());
            for value in ["did:plc:", "192.0.2.1", "private-skey", "https://"] {
                assert!(!serde_json::to_string(&m).unwrap().contains(value));
            }
        }
    }
    #[tokio::test]
    async fn verified_owner_only_at_start_and_delivery() {
        use crate::{mail::SharedMailer, state, xrpc::server::Mailer};
        struct Capture(mpsc::Sender<(Mail, oneshot::Sender<()>)>);
        impl Mailer for Capture {
            fn send(&self, _: &Mail) {
                panic!("missing transport receipt")
            }
            fn send_alert(&self, mail: &Mail, accepted: oneshot::Sender<()>) {
                self.0.try_send((mail.clone(), accepted)).unwrap();
            }
        }
        let (tx, rx) = mpsc::channel(8);
        let (out, mut received) = mpsc::channel(8);
        let gate = Arc::new(Gate {
            agent: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa".into(),
            owner: "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb".into(),
            skey: "private-skey".into(),
            client: "http://localhost".into(),
            allowed: vec!["did:plc:aaaaaaaaaaaaaaaaaaaaaaaa".into()].into(),
            audit_key: [1; 32],
            private_alert: tx.clone(),
        });
        let app = crate::server::build(crate::server::Config {
            vault_gate: Some(gate.clone()),
            mailer: Some(SharedMailer(Arc::new(Capture(out)))),
            mail_daily_budget: 1,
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
        // Saturate both ordinary account-mail budgets before all four alerts.
        use crate::ratelimit::{MAIL_NODE_HOUR, NODE_KEY};
        let rl = &app.ratelimit;
        assert!(rl.consume_cluster_mail(&app.store, "mail:test", false).await.is_ok());
        assert!(rl.consume_cluster_mail(&app.store, "mail:test", false).await.is_err());
        let spend = || rl.consume_unbypassable(&[&MAIL_NODE_HOUR], NODE_KEY, "mail:test", false);
        for _ in 0..MAIL_NODE_HOUR.points {
            assert!(spend().is_ok());
        }
        assert!(spend().is_err());
        start(&app, rx).await.unwrap();
        put("new@example.test", true).await.unwrap();
        for event in [Alert::Denied, Alert::Denied, Alert::AuditFailure, Alert::AdmissionLimit, Alert::NetworkChanged] {
            super::super::alert(&tx, &gate.owner, event);
        }
        let mut labels = vec!["Denied", "AuditFailure", "AdmissionLimit", "NetworkChanged"];
        for _ in 0..4 {
            let (m, ack) =
                tokio::time::timeout(std::time::Duration::from_secs(5), received.recv()).await.unwrap().unwrap();
            ack.send(()).unwrap();
            assert_eq!(m.to, "new@example.test");
            let idx = labels.iter().position(|label| m.subject == format!("Vault read alert: {label}")).unwrap();
            labels.remove(idx);
            assert_eq!(m.purpose, "vault_read_alert");
            for secret in [&gate.agent, &gate.owner, &gate.skey] {
                assert!(!serde_json::to_string(&m).unwrap().contains(secret));
            }
        }
        let (tx, pending) = watch::channel(0u64);
        let task = tokio::spawn(drain(
            Arc::downgrade(&app),
            gate.owner.clone(),
            Alert::Denied,
            pending,
            Duration::from_millis(100),
            [Duration::from_millis(1); 2],
        ));
        tx.send(1).unwrap();
        let next = || Duration::from_secs(3);
        let (_, first) = tokio::time::timeout(next(), received.recv()).await.unwrap().unwrap();
        drop(first); // failed transport must not spend the hour
        let (retry, accepted) = tokio::time::timeout(next(), received.recv()).await.unwrap().unwrap();
        assert!(retry.body.contains("Events: 1."));
        tx.send(3).unwrap();
        accepted.send(()).unwrap();
        assert!(tokio::time::timeout(Duration::from_millis(10), received.recv()).await.is_err());
        let (summary, ack) = tokio::time::timeout(next(), received.recv()).await.unwrap().unwrap();
        assert!(summary.body.contains("Events: 2."));
        drop(ack);
        for _ in 0..2 {
            drop(tokio::time::timeout(next(), received.recv()).await.unwrap().unwrap());
        }
        assert!(tokio::time::timeout(Duration::from_millis(30), received.recv()).await.is_err());
        task.abort();
        put("new@example.test", false).await.unwrap();
        assert!(!deliver(&app, &gate.owner, Alert::Denied, 1).await);
        assert!(received.try_recv().is_err());
    }
}

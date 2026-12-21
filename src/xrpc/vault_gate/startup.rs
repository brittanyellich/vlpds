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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Destination {
    url: String,
    bearer: String,
}
fn receiver(raw: &str) -> Option<(reqwest::Url, reqwest::header::HeaderValue)> {
    if raw.len() > 4096 {
        return None;
    }
    let Destination { url, bearer } = serde_json::from_str(raw).ok()?;
    let parsed = reqwest::Url::parse(&url).ok()?;
    // No credentials in the URL (including query strings or secret path segments).
    if parsed.scheme() != "https"
        || parsed.domain().is_none_or(|d| !d.contains('.') || d.ends_with(".localhost") || d.ends_with(".local"))
        || url != format!("{}/vault-alert", parsed.origin().ascii_serialization())
        || parsed.port().is_some()
        || !(32..=256).contains(&bearer.len())
        || !bearer.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return None;
    }
    let mut header = reqwest::header::HeaderValue::from_str(&format!("Bearer {bearer}")).ok()?;
    header.set_sensitive(true);
    Some((parsed, header))
}

fn code(event: Alert) -> &'static str {
    match event {
        Alert::Denied => "denied",
        Alert::AuditFailure => "audit_failure",
        Alert::AdmissionLimit => "admission_limit",
        Alert::NetworkChanged => "network_changed",
    }
}

pub fn from_environment() -> Option<std::sync::Arc<Gate>> {
    let get = |k| std::env::var(k).ok();
    let (tx, mut rx) = mpsc::channel(32);
    let gate =
        parse(&get("VLPDS_MCP_VAULT_FEATURE")?, &get("VLPDS_MCP_VAULT_CARD")?, &get("VLPDS_MCP_VAULT_AUDIT_KEY")?, tx)?;
    let (url, auth) = receiver(&get("VLPDS_MCP_VAULT_ALERT")?)?;
    let http = reqwest::Client::builder()
        .no_proxy()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .ok()?;
    tokio::spawn(async move {
        while let Some(event) = rx.recv().await {
            let sent = http
                .post(url.clone())
                .header(reqwest::header::AUTHORIZATION, auth.clone())
                .json(&serde_json::json!({"code":code(event)}))
                .send()
                .await;
            if !sent.is_ok_and(|r| r.status().is_success()) {
                super::dropped();
            }
        }
    });
    Some(std::sync::Arc::new(gate))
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
    fn secret_destination_has_no_url_credentials() {
        let raw = |url: &str| json!({"url":url,"bearer":"x".repeat(43)}).to_string();
        let good = "https://alerts.example/vault-alert";
        let (_, header) = receiver(&raw(good)).unwrap();
        assert!(header.is_sensitive());
        for bad in [
            "http://alerts.example/vault-alert",
            "https://127.0.0.1/vault-alert",
            "https://user@alerts.example/vault-alert",
            "https://alerts.example/vault-alert?secret",
            "https://alerts.example/private",
            "https://alerts.example:8443/vault-alert",
        ] {
            assert!(receiver(&raw(bad)).is_none());
        }
        assert!(receiver(&json!({"url":good,"bearer":""}).to_string()).is_none());
    }
}

//! Private audit retention and the limited agent view. No endpoint is mounted.
//! Callers supply trusted PDS timestamps in Unix seconds and authenticated
//! credentials after checking current account/session status. Keep enforcement
//! state separate: purging history must never re-enable an account or grant.
use crate::xrpc::authn::Credentials;
use serde::Serialize;

const RETENTION: u64 = 90 * 24 * 60 * 60;

#[derive(Clone, Copy, Debug, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Outcome {
    Requested,
    Approved,
    Denied,
    Issued,
    Refreshed,
    RefreshDenied,
    BindingChanged,
    Revoked,
    Disconnected,
}

/// Narrow projection of a private event. The first application is Chat.
/// Never pass arbitrary app labels, owner reasons or URLs to the agent.
pub struct ChatEvent<'a> {
    pub agent_did: &'a str,
    pub recorded_at: u64,
    pub outcome: Outcome,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChatReceipt {
    recorded_at: u64,
    outcome: Outcome,
}

/// Also filter at read time if physical deletion is delayed. A future
/// timestamp is invisible but clock rollback must not destroy the record.
pub fn purge_due(recorded_at: u64, now: u64) -> bool {
    now.checked_sub(recorded_at).is_some_and(|age| age >= RETENTION)
}

pub fn agent_receipt(credentials: &Credentials, event: &ChatEvent<'_>, now: u64) -> Option<ChatReceipt> {
    // Subject-bearing service tokens, app passwords and ordinary OAuth
    // grants confer no account audit permission.
    let Credentials::Session { did } = credentials else { return None };
    if did.is_empty() || did != event.agent_did || event.recorded_at > now || purge_due(event.recorded_at, now) {
        return None;
    }
    Some(ChatReceipt { recorded_at: event.recorded_at, outcome: event.outcome })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event() -> ChatEvent<'static> {
        ChatEvent { agent_did: "did:web:agent.example", recorded_at: 100, outcome: Outcome::RefreshDenied }
    }

    #[test]
    fn only_the_subject_sees_the_minimal_receipt() {
        let own = Credentials::Session { did: event().agent_did.into() };
        let receipt = agent_receipt(&own, &event(), 100).unwrap();
        assert_eq!(
            serde_json::to_value(receipt).unwrap(),
            serde_json::json!({"recordedAt":100,"outcome":"refreshDenied"})
        );
        for did in ["did:web:owner.example", "did:web:other.example", ""] {
            assert!(agent_receipt(&Credentials::Session { did: did.into() }, &event(), 100).is_none());
        }
    }

    #[test]
    fn other_credentials_do_not_inherit_access() {
        let did = event().agent_did.to_owned();
        for credentials in [
            Credentials::Admin { operator: None },
            Credentials::Takendown { did: did.clone() },
            Credentials::UserServiceAuth { did: did.clone() },
            Credentials::OAuth {
                did: did.clone(),
                client_id: "https://chat.example".into(),
                scopes: crate::oauth::ScopeSet::new("atproto"),
            },
            Credentials::AppPassword { did, privileged: true, scopes: None },
        ] {
            assert!(agent_receipt(&credentials, &event(), 100).is_none());
        }
    }

    #[test]
    fn exact_cutoff_applies_before_cleanup() {
        let own = Credentials::Session { did: event().agent_did.into() };
        let expires = 100 + RETENTION;
        assert!(agent_receipt(&own, &event(), expires - 1).is_some());
        assert!(agent_receipt(&own, &event(), expires).is_none());
        assert!(purge_due(100, expires));
        assert!(!purge_due(100, expires - 1));
        assert!(agent_receipt(&own, &event(), 99).is_none());
        assert!(!purge_due(u64::MAX, 0));
        assert!(purge_due(0, u64::MAX));
    }
}

//! Account-wide emergency stop policy. No routes or storage are mounted here.
//!
//! Inputs are canonical account DIDs from authenticated server state. Keep one
//! durable row per enrolled agent across unlink and re-enrollment. Compare and
//! swap the entire row with the audit event. Never recreate a missing row on
//! the login path. This check supplements normal authentication and app policy.

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessState {
    owner: String,
    agent: String,
    generation: u64,
    stopped: bool,
}

/// Server-side snapshot for a direct or delegated login, pending approval,
/// session or refresh family. Never accept this from the browser.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stamp {
    agent: String,
    generation: u64,
}

impl AccessState {
    /// Only for the first verified enrollment, under a create-only condition.
    pub fn enroll(owner: &str, agent: &str) -> Option<Self> {
        if owner.is_empty() || agent.is_empty() || owner == agent {
            return None;
        }
        Some(Self { owner: owner.into(), agent: agent.into(), generation: 1, stopped: false })
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Caller authenticates the owner and checks request integrity. The
    /// emergency stop must remain available during public proof outages.
    /// Resume requires a separate explicit owner decision.
    pub fn transition(&self, owner: &str, agent: &str, expected: u64, stop: bool) -> Option<Self> {
        if owner != self.owner || agent != self.agent || expected != self.generation || self.stopped == stop {
            return None;
        }
        Some(Self { generation: expected.checked_add(1)?, stopped: stop, ..self.clone() })
    }

    /// Capture once at the start of a new login. Never restamp on refresh.
    pub fn begin(&self, agent: &str) -> Option<Stamp> {
        (!self.stopped && self.agent == agent).then(|| Stamp { agent: self.agent.clone(), generation: self.generation })
    }
}

/// Re-read authoritative state on redemption, refresh and each use. Missing
/// stamps (including pre-enrollment credentials) fail closed for enrolled
/// agents. An issue transaction must also condition on the same generation.
pub fn current(state: Option<&AccessState>, agent: &str, stamp: Option<&Stamp>) -> bool {
    match (state, stamp) {
        (Some(row), Some(ticket)) => {
            !row.stopped && row.agent == agent && ticket.agent == agent && row.generation == ticket.generation
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resume_never_revives_outstanding_work() {
        let active = AccessState::enroll("owner", "agent").unwrap();
        let old = active.begin("agent").unwrap();
        assert!(current(Some(&active), "agent", Some(&old)));
        let stopped = active.transition("owner", "agent", 1, true).unwrap();
        assert!(stopped.begin("agent").is_none());
        assert!(!current(Some(&stopped), "agent", Some(&old)));
        assert!(stopped.transition("owner", "agent", 1, false).is_none());
        let resumed = stopped.transition("owner", "agent", 2, false).unwrap();
        assert!(!current(Some(&resumed), "agent", Some(&old)));
        assert!(current(Some(&resumed), "agent", resumed.begin("agent").as_ref()));
    }

    #[test]
    fn missing_evidence_and_cross_account_use_fail() {
        let a = AccessState::enroll("owner", "a").unwrap();
        let b = AccessState::enroll("owner", "b").unwrap();
        let stamp = a.begin("a");
        assert!(!current(None, "a", stamp.as_ref()));
        assert!(!current(Some(&a), "a", None));
        assert!(!current(Some(&b), "b", stamp.as_ref()));
        assert!(!current(Some(&a), "b", stamp.as_ref()));
        assert!(a.begin("b").is_none());
        assert!(a.transition("other", "a", 1, true).is_none());
        assert!(a.transition("owner", "b", 1, true).is_none());
        assert!(a.transition("owner", "a", 1, false).is_none());
    }

    #[test]
    fn no_self_enrollment_or_counter_wrap() {
        assert!(AccessState::enroll("a", "a").is_none());
        assert!(AccessState::enroll("", "a").is_none());
        let mut a = AccessState::enroll("owner", "a").unwrap();
        a.generation = u64::MAX;
        assert!(a.transition("owner", "a", u64::MAX, true).is_none());
    }
}

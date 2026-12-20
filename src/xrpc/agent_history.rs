//! Bounded local maintenance for audit rows and expired Chat material.
//! Scan only explicitly selected namespaces. Never delete a barrier, family marker
//! or tombstone, even if the associated event has aged out.
use super::{
    cas::{Cond, Op},
    App, XResult,
};
use crate::agent_app_receipts::purge_due;
use crate::state;
use serde::{Deserialize, Serialize};
use vlatproto::xrpc::XrpcError;

const PREFIX: &str = "agent-access/v1/stops/";
const PAGE: usize = 64;
#[cfg(test)]
const WINDOW: u64 = 90 * 86400;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Stop {
    pub(crate) owner: String,
    pub(crate) agent: String,
    pub(crate) at: u64,
    pub(crate) action: String,
}

/// Opaque in-process continuation. Start over after restart or partition move.
pub struct Cursor {
    agent: String,
    after: Vec<u8>,
    kind: History,
}

pub struct Batch {
    pub removed: usize,
    pub skipped_invalid: usize,
    pub next: Option<Cursor>,
}

/// Use the partition owner's trusted clock. Restart at the beginning on
/// subsequent sweeps: concurrent inserts behind the cursor wait one sweep.
pub async fn purge_stops(app: &App, agent: &str, now: u64, cursor: Option<Cursor>) -> XResult<Batch> {
    purge(app, agent, now, History::Stops, cursor).await
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum History {
    Stops,
    Receipts,
    Spent,
    Grants,
    Locators,
    Proofs,
}

impl History {
    fn prefix(self) -> &'static str {
        match self {
            Self::Stops => PREFIX,
            Self::Receipts => super::agent_phone::controls::EVENTS,
            Self::Spent => "agent-access/v1/spent/",
            Self::Locators => super::agent_phone::LOCATORS,
            Self::Grants => "agent-access/v1/chat/",
            Self::Proofs => "agent-access/v1/used/",
        }
    }

    fn due(self, did: &str, key: &str, value: &[u8], now: u64) -> Option<bool> {
        let hex = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_hexdigit());
        match self {
            Self::Stops if hex(key, 32) && value.len() <= 4096 => {
                let event: Stop = serde_json::from_slice(value).ok()?;
                (event.agent == did
                    && event.action == "stop"
                    && vlatproto::syntax::valid_did(&event.owner)
                    && event.owner != did)
                    .then(|| purge_due(event.at, now))
            }
            Self::Receipts if value.len() <= 4096 => {
                let row: super::agent_phone::controls::Event = serde_json::from_slice(value).ok()?;
                let (ts, id) = key.split_once('-')?;
                (row.agent == did && ts == format!("{:016x}", !row.at) && hex(id, 32)).then(|| purge_due(row.at, now))
            }
            Self::Spent if value.len() <= 32 => {
                let (family, hash) = key.split_once('/')?;
                if !hex(family, 32)
                    || hash.len() != 43
                    || !hash.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                {
                    return None;
                }
                Some(purge_due(serde_json::from_slice(value).ok()?, now))
            }
            Self::Locators if hex(key, 64) && value.len() <= 64 => {
                let (id, expiry) = serde_json::from_slice::<(&str, u64)>(value).ok()?;
                hex(id, 32).then_some(now >= expiry)
            }
            Self::Grants if hex(key, 32) => super::agent_phone::expired_grant(did, value, now),
            Self::Proofs if hex(key, 64) && value.len() <= 128 => {
                let expires = serde_json::from_slice::<u64>(value)
                    .ok()
                    .or_else(|| {
                        let (state, expiry) = serde_json::from_slice::<(String, u64)>(value).ok()?;
                        (state == "completed").then_some(expiry)
                    })
                    .or_else(|| {
                        let (state, expiry, device) = serde_json::from_slice::<(&str, u64, &str)>(value).ok()?;
                        (state == "completed" && crate::oauth::store::valid_device_id(device)).then_some(expiry)
                    })?;
                Some(now >= expires)
            }
            _ => None,
        }
    }
}

pub async fn purge(app: &App, agent: &str, now: u64, kind: History, cursor: Option<Cursor>) -> XResult<Batch> {
    let partition_did = if kind == History::Proofs {
        let pilot = app
            .config
            .legacy_pilot
            .as_ref()
            .filter(|p| p.agent == agent && p.owner != agent)
            .ok_or_else(|| XrpcError::bad("InvalidAgent", "Missing proof partition"))?;
        pilot.owner.as_str()
    } else {
        agent
    };
    scan_partition(app, partition_did, now, kind, cursor).await
}

async fn scan_partition(app: &App, agent: &str, now: u64, kind: History, cursor: Option<Cursor>) -> XResult<Batch> {
    if !vlatproto::syntax::valid_did(agent) {
        return Err(XrpcError::bad("InvalidAgent", "Expected an account DID"));
    }
    let partition = app.partition(agent)?;
    let prefix = state::private_key(agent, kind.prefix());
    let hi = vlsync_store::keys::prefix_end(&prefix);
    let lo = match cursor {
        Some(c) if c.agent == agent && c.kind == kind => c.after,
        Some(_) => return Err(XrpcError::bad("InvalidCursor", "Wrong audit partition")),
        None => prefix.clone(),
    };
    let mut scan = partition.db.scan_with_options(lo..hi, &Default::default()).await.map_err(XrpcError::from_err)?;
    let mut batch = Batch { removed: 0, skipped_invalid: 0, next: None };
    for index in 0..PAGE {
        let Some(kv) = scan.next().await.map_err(XrpcError::from_err)? else { break };
        if index + 1 == PAGE {
            let mut after = kv.key.to_vec();
            after.push(0);
            batch.next = Some(Cursor { agent: agent.into(), after, kind });
        }
        let Ok(suffix) = std::str::from_utf8(&kv.key[prefix.len()..]) else {
            batch.skipped_invalid += 1;
            continue;
        };
        match kind.due(agent, suffix, &kv.value, now) {
            Some(true) => {}
            Some(false) => continue,
            None => {
                batch.skipped_invalid += 1;
                continue;
            }
        }
        let name = format!("{}{suffix}", kind.prefix());
        let expected = Cond::eq(&name, Some(kv.value));
        if app.private_cas(agent, vec![expected], vec![Op::put(name, None)]).await?.applied {
            batch.removed += 1;
        }
    }
    Ok(batch)
}

// The partition owner alone scans. Keep one page per namespace per tick,
// and restart on local ownership changes or errors. No customer data in alerts.
struct Sweep {
    cursors: [(History, Option<Cursor>); 6],
}

impl Sweep {
    fn new() -> Self {
        use History::*;
        Self { cursors: [Stops, Receipts, Spent, Grants, Proofs, Locators].map(|kind| (kind, None)) }
    }

    async fn tick(&mut self, app: &App, now: u64, alert: impl Fn(History, usize)) {
        let Some(pilot) = &app.config.legacy_pilot else { return };
        for (kind, cursor) in &mut self.cursors {
            let did = if *kind == History::Proofs { &pilot.owner } else { &pilot.agent };
            if app.remote_owner(did).is_some() {
                *cursor = None;
                continue;
            }
            match purge(app, &pilot.agent, now, *kind, cursor.take()).await {
                Ok(batch) => {
                    if batch.skipped_invalid != 0 {
                        alert(*kind, batch.skipped_invalid);
                    }
                    *cursor = batch.next;
                }
                Err(_) => tracing::error!(?kind, "agent history purge failed"),
            }
        }
    }
}

pub(crate) fn start(app: &std::sync::Arc<App>) {
    if app.config.legacy_pilot.is_none() {
        return;
    }
    let weak = std::sync::Arc::downgrade(app);
    tokio::spawn(async move {
        let mut sweep = Sweep::new();
        let mut timer = tokio::time::interval(std::time::Duration::from_secs(60));
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            timer.tick().await;
            let Some(app) = weak.upgrade() else { break };
            sweep
                .tick(&app, super::server::now_secs(), |kind, skipped_invalid| {
                    tracing::error!(?kind, skipped_invalid, "agent history purge skipped invalid rows");
                })
                .await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_mounted_fixture::common::TestServer;
    use bytes::Bytes;

    #[test]
    fn spent_and_used_expire_only_at_their_own_boundary() {
        let digest = crate::oauth::store::hash_secret("fixture");
        let key = format!("{:032x}/{digest}", 1);
        assert_eq!(History::Spent.due("a", &key, b"42", 41 + WINDOW), Some(false));
        assert_eq!(History::Spent.due("a", &key, b"42", 42 + WINDOW), Some(true));
        assert_eq!(History::Spent.due("a", "barrier", b"42", 42 + WINDOW), None);
        let name = "a".repeat(64);
        let locator = serde_json::to_vec(&("a".repeat(32), 42)).unwrap();
        assert_eq!(History::Locators.due("a", &name, &locator, 41), Some(false));
        assert_eq!(History::Locators.due("a", &name, &locator, 42), Some(true));
        assert_eq!(History::Locators.due("a", &name, b"{}", 42), None);
        let completed = br#"["completed",42,"dev-test"]"#;
        assert_eq!(History::Proofs.due("a", &name, completed, 41), Some(false));
        assert_eq!(History::Proofs.due("a", &name, completed, 42), Some(true));
        assert_eq!(History::Proofs.due("a", &name, br#"["completed",42,"invalid"]"#, 42), None);
        assert_eq!(History::Proofs.due("a", &name, b"42", 41), Some(false));
        assert_eq!(History::Proofs.due("a", &name, br#"["completed",42]"#, 42), Some(true));
    }

    #[tokio::test]
    async fn proofs_are_in_the_owner_partition() -> Result<(), String> {
        let owner = "did:web:principal.example";
        let agent = "did:web:agent.example";
        let s = TestServer::spawn_lone(|c| {
            c.shards = 1;
            c.workers = 1;
            c.legacy_pilot = Some(super::super::agent_legacy::Pilot {
                owner: owner.into(),
                agent: agent.into(),
                host_spki_sha256: [1; 32],
            });
        })
        .await;
        let key = format!("{}{}", History::Proofs.prefix(), "a".repeat(64));
        let err = |e: XrpcError| e.message;
        for did in [agent, owner] {
            s.app.private_cas(did, vec![], vec![Op::put(&key, Some(Bytes::from_static(b"42")))]).await.map_err(err)?;
        }
        let bad = format!("{}bad", History::Spent.prefix());
        s.app
            .private_cas(agent, vec![], vec![Op::put(&bad, Some(Bytes::from_static(b"invalid")))])
            .await
            .map_err(err)?;
        let alerts = std::cell::RefCell::new(Vec::new());
        Sweep::new().tick(&s.app, 42, |kind, count| alerts.borrow_mut().push((kind, count))).await;
        assert_eq!(alerts.into_inner(), vec![(History::Spent, 1)]);
        assert!(s.app.get_private(agent, &bad).await.map_err(err)?.is_some());
        assert!(s.app.get_private(owner, &key).await.map_err(err)?.is_none());
        assert!(s.app.get_private(agent, &key).await.map_err(err)?.is_some());
        crate::server::shutdown(&s.app).await;
        Ok(())
    }

    #[tokio::test]
    async fn bounded_retryable_and_isolated() {
        let s = TestServer::spawn().await;
        let a = s.create_account("firstagent").await.did;
        let b = s.create_account("secondagent").await.did;
        let name = |n: usize| format!("{PREFIX}{n:032x}");
        let event = |agent: &str, at: u64| {
            Bytes::from(
                serde_json::json!({
                    "agent":agent,"at":at,"owner":"did:web:owner.example","action":"stop"
                })
                .to_string(),
            )
        };
        let mut rows: Vec<_> = (0..=PAGE).map(|i| Op::put(name(i), Some(event(&a, 10)))).collect();
        let protected = ["agent-access/v1/barrier", "agent-access/v1/families/1"];
        for key in protected {
            rows.push(Op::put(key, Some(event(&a, 10))));
        }
        rows.push(Op::put(name(PAGE + 1), Some(event(&a, 11))));
        rows.push(Op::put(name(PAGE + 2), Some(event(&b, 10))));
        rows.push(Op::put(name(PAGE + 3), Some(Bytes::from_static(b"bad"))));
        rows.push(Op::put(name(PAGE + 4), Some(event(&a, u64::MAX))));
        s.app.private_cas(&a, vec![], rows).await.map_err(|e| e.message).unwrap();
        s.app
            .private_cas(&b, vec![], vec![Op::put(name(0), Some(event(&b, 10)))])
            .await
            .map_err(|e| e.message)
            .unwrap();
        let sweep = |cursor| purge_stops(&s.app, &a, WINDOW + 10, cursor);
        let first = sweep(None).await.map_err(|e| e.message).unwrap();
        assert_eq!(first.removed, PAGE);
        assert!(first.next.is_some());
        let last = sweep(first.next).await.map_err(|e| e.message).unwrap();
        assert_eq!((last.removed, last.skipped_invalid), (1, 2));
        assert!(last.next.is_none());
        assert_eq!(sweep(None).await.map_err(|e| e.message).unwrap().removed, 0);
        for key in protected {
            assert_eq!(s.app.get_private(&a, key).await.map_err(|e| e.message).unwrap(), Some(event(&a, 10)));
        }
        assert_eq!(s.app.get_private(&b, &name(0)).await.map_err(|e| e.message).unwrap(), Some(event(&b, 10)));
        for i in PAGE + 1..=PAGE + 4 {
            assert!(s.app.get_private(&a, &name(i)).await.map_err(|e| e.message).unwrap().is_some());
        }
        crate::server::shutdown(&s.app).await;
    }
}

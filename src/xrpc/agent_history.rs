//! Local partition maintenance for private stop audit rows. No route or timer.
//! Only the audit namespace is scanned. Never delete a barrier, family marker
//! or tombstone, even if the associated event has aged out.
use super::{
    cas::{Cond, Op},
    App, XResult,
};
use crate::state;
use serde::Deserialize;
use vlatproto::xrpc::XrpcError;

const PREFIX: &str = "agent-access/v1/stops/";
const PAGE: usize = 64;
const WINDOW: u64 = 90 * 86400;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Stop {
    owner: String,
    agent: String,
    at: u64,
    action: String,
}

/// Opaque in-process continuation. Start over after restart or partition move.
pub struct Cursor {
    agent: String,
    after: Vec<u8>,
}

pub struct Batch {
    pub removed: usize,
    pub skipped_invalid: usize,
    pub next: Option<Cursor>,
}

/// Use the partition owner's trusted clock. Restart at the beginning on
/// subsequent sweeps: concurrent inserts behind the cursor wait one sweep.
pub async fn purge_stops(app: &App, agent: &str, now: u64, cursor: Option<Cursor>) -> XResult<Batch> {
    if !vlatproto::syntax::valid_did(agent) {
        return Err(XrpcError::bad("InvalidAgent", "Expected an account DID"));
    }
    let partition = app.partition(agent)?;
    let prefix = state::private_key(agent, PREFIX);
    let hi = vlsync_store::keys::prefix_end(&prefix);
    let lo = match cursor {
        Some(c) if c.agent == agent => c.after,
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
            batch.next = Some(Cursor { agent: agent.into(), after });
        }
        let suffix = &kv.key[prefix.len()..];
        if suffix.len() != 32 || !suffix.iter().all(u8::is_ascii_hexdigit) || kv.value.len() > 4096 {
            batch.skipped_invalid += 1;
            continue;
        }
        let Ok(event) = serde_json::from_slice::<Stop>(&kv.value) else {
            batch.skipped_invalid += 1;
            continue;
        };
        if event.agent != agent
            || event.action != "stop"
            || !vlatproto::syntax::valid_did(&event.owner)
            || event.owner == agent
        {
            batch.skipped_invalid += 1;
            continue;
        }
        if now.checked_sub(event.at).is_none_or(|age| age < WINDOW) {
            continue;
        }
        let name = format!("{PREFIX}{}", String::from_utf8_lossy(suffix));
        let expected = Cond::eq(&name, Some(kv.value));
        if app.private_cas(agent, vec![expected], vec![Op::put(name, None)]).await?.applied {
            batch.removed += 1;
        }
    }
    Ok(batch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_mounted_fixture::common::TestServer;
    use bytes::Bytes;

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

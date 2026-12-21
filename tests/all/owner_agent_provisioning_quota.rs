//! Owner-only aggregate read over the provisioning journal.

use crate::common::{Auth, TestServer, HANDLE_DOMAIN};
use serde_json::{json, Value};
use vlpds::xrpc::agent_provisioning::{Journal, SignupOutcome};
use vlpds::xrpc::XResult;

const QUOTA: &str = "vlpds.agent.getProvisioningQuota";
const LIMIT: usize = 10;
const AGENT: &str = "did:plc:testagentaaaaaaaaaaaaaaa";

#[track_caller]
fn ok<T>(result: XResult<T>) -> T {
    result.unwrap_or_else(|error| panic!("{}: {}", error.error, error.message))
}

fn expected(reserved: u64, pending: u64, ready: u64, uncertain: u64) -> Value {
    let occupied = reserved + pending + ready + uncertain;
    json!({
        "limit": LIMIT,
        "occupied": occupied,
        "remaining": LIMIT as u64 - occupied,
        "states": {"reserved": reserved, "pending": pending, "ready": ready, "needsReconciliation": uncertain},
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn owner_provisioning_quota_is_owner_scoped_and_counts_every_state() {
    let server = TestServer::spawn().await;
    let alice = server.create_account("quotaowner").await;
    let bob = server.create_account("quotaother").await;

    assert_eq!(server.xrpc.get(QUOTA, &[], &Auth::None).await.status, 401);
    assert_eq!(server.xrpc.get(QUOTA, &[], &Auth::Admin).await.status, 401);
    let app_password = server
        .xrpc
        .post("com.atproto.server.createAppPassword", &json!({"name": "quota", "privileged": true}), &alice.auth())
        .await
        .ok()["password"]
        .as_str()
        .unwrap()
        .to_owned();
    let app_session = server.create_session(&alice.handle, &app_password).await.ok();
    let app_auth = Auth::Bearer(app_session["accessJwt"].as_str().unwrap().to_owned());
    assert_eq!(server.xrpc.get(QUOTA, &[], &app_auth).await.status, 401);

    let empty = server.xrpc.get(QUOTA, &[], &alice.auth()).await;
    assert_eq!(empty.headers.get("cache-control").and_then(|v| v.to_str().ok()), Some("no-store"));
    assert_eq!(empty.ok(), expected(0, 0, 0, 0));

    // Bob fills his journal with every state; Alice's numbers must not move.
    let other = Journal::new(&server.app, &bob.did);
    for id in ["b1", "b2", "b3", "b4"] {
        ok(other.reserve(id, &format!("other{id}.{HANDLE_DOMAIN}"), LIMIT).await);
    }
    let attempt = ok(other.claim("b2").await).unwrap();
    ok(other.settle("b2", attempt, SignupOutcome::PlcUncertain).await);
    ok(other.claim("b3").await);
    assert_eq!(server.xrpc.get(QUOTA, &[], &alice.auth()).await.ok(), expected(0, 0, 0, 0));
    assert_eq!(server.xrpc.get(QUOTA, &[], &bob.auth()).await.ok(), expected(2, 1, 0, 1));

    let journal = Journal::new(&server.app, &alice.did);
    for i in 0..LIMIT {
        ok(journal.reserve(&format!("op{i}"), &format!("op{i}.{HANDLE_DOMAIN}"), LIMIT).await);
    }
    let ready = ok(journal.claim("op0").await).unwrap();
    ok(journal.settle("op0", ready, SignupOutcome::Created { did: AGENT.into() }).await);
    let uncertain = ok(journal.claim("op1").await).unwrap();
    ok(journal.settle("op1", uncertain, SignupOutcome::PlcUncertain).await);
    ok(journal.claim("op2").await);
    let full = expected(7, 1, 1, 1);
    let body = server.xrpc.get(QUOTA, &[], &alice.auth()).await.ok();
    assert_eq!(body, full);
    let text = body.to_string();
    assert!(!text.contains(AGENT) && !text.contains(&alice.did) && !text.contains("op0"));

    // A same-operation retry at quota reuses its row; a new one is refused.
    ok(journal.reserve("op3", &format!("op3.{HANDLE_DOMAIN}"), LIMIT).await);
    let refused = journal.reserve("extra", &format!("extra.{HANDLE_DOMAIN}"), LIMIT).await.unwrap_err();
    assert_eq!(refused.error, "AgentQuotaExceeded");
    assert_eq!(server.xrpc.get(QUOTA, &[], &alice.auth()).await.ok(), full);
    assert_eq!(server.xrpc.get(QUOTA, &[], &bob.auth()).await.ok(), expected(2, 1, 0, 1));

    // Deactivated owners lose access like the other owner endpoints.
    server.xrpc.post("com.atproto.server.deactivateAccount", &json!({}), &alice.auth()).await.ok();
    assert_eq!(server.xrpc.get(QUOTA, &[], &alice.auth()).await.status, 401);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn operator_provisioning_accepts_64_slots_and_preserves_retries() {
    let server = TestServer::spawn().await;
    let owner = server.create_account("quotaoperator").await;
    let journal = Journal::new(&server.app, &owner.did);
    for i in 0..64 {
        ok(journal.reserve(&format!("op{i}"), &format!("op{i}.{HANDLE_DOMAIN}"), 64).await);
    }
    ok(journal.reserve("op63", &format!("op63.{HANDLE_DOMAIN}"), 64).await);
    let refused = journal.reserve("op64", &format!("op64.{HANDLE_DOMAIN}"), 64).await.unwrap_err();
    assert_eq!(refused.error, "AgentQuotaExceeded");
}

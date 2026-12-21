//! Owner-only lookup of unfinished provisioning operations for lost-tab recovery.

use crate::common::{Auth, TestServer, HANDLE_DOMAIN};
use serde_json::{json, Value};
use vlpds::xrpc::agent_provisioning::{Journal, SignupOutcome};
use vlpds::xrpc::XResult;

const UNFINISHED: &str = "vlpds.agent.listUnfinishedProvisioning";
const LIMIT: usize = 10;
const AGENT: &str = "did:plc:testagentbbbbbbbbbbbbbbb";

#[track_caller]
fn ok<T>(result: XResult<T>) -> T {
    result.unwrap_or_else(|error| panic!("{}: {}", error.error, error.message))
}

fn op(id: &str, handle: &str, status: &str) -> Value {
    json!({"operationId": id, "handle": handle, "status": status})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unfinished_provisioning_is_owner_scoped_minimal_and_read_only() {
    let server = TestServer::spawn().await;
    let alice = server.create_account("unfinishedowner").await;
    let bob = server.create_account("unfinishedother").await;

    assert_eq!(server.xrpc.get(UNFINISHED, &[], &Auth::None).await.status, 401);
    assert_eq!(server.xrpc.get(UNFINISHED, &[], &Auth::Admin).await.status, 401);
    let app_password = server
        .xrpc
        .post("com.atproto.server.createAppPassword", &json!({"name": "recover", "privileged": true}), &alice.auth())
        .await
        .ok()["password"]
        .as_str()
        .unwrap()
        .to_owned();
    let app_session = server.create_session(&alice.handle, &app_password).await.ok();
    let app_auth = Auth::Bearer(app_session["accessJwt"].as_str().unwrap().to_owned());
    assert_eq!(server.xrpc.get(UNFINISHED, &[], &app_auth).await.status, 401);

    let empty = server.xrpc.get(UNFINISHED, &[], &alice.auth()).await;
    assert_eq!(empty.headers.get("cache-control").and_then(|v| v.to_str().ok()), Some("no-store"));
    assert_eq!(empty.ok(), json!({"operations": []}));

    // Bob's unfinished rows never appear for Alice.
    let other = Journal::new(&server.app, &bob.did);
    ok(other.reserve("bobop", &format!("bobagent.{HANDLE_DOMAIN}"), LIMIT).await);
    ok(other.claim("bobop").await);

    let journal = Journal::new(&server.app, &alice.did);
    let handle = |name: &str| format!("{name}.{HANDLE_DOMAIN}");
    for id in ["done", "held", "inflight", "unsure"] {
        ok(journal.reserve(id, &handle(id), LIMIT).await);
    }
    let ready = ok(journal.claim("done").await).unwrap();
    ok(journal.settle("done", ready, SignupOutcome::Created { did: AGENT.into() }).await);
    ok(journal.claim("inflight").await);
    let uncertain = ok(journal.claim("unsure").await).unwrap();
    ok(journal.settle("unsure", uncertain, SignupOutcome::PlcUncertain).await);

    let before = ok(server.app.get_private(&alice.did, "agent-provisioning/v1").await);
    let body = server.xrpc.get(UNFINISHED, &[], &alice.auth()).await.ok();
    assert_eq!(
        body,
        json!({"operations": [
            op("held", &handle("held"), "reserved"),
            op("inflight", &handle("inflight"), "pending"),
            op("unsure", &handle("unsure"), "needsReconciliation"),
        ]})
    );
    let text = body.to_string();
    for forbidden in
        [AGENT, alice.did.as_str(), bob.did.as_str(), "bobop", "done", "did:", "attempt", "email", "password"]
    {
        assert!(!text.contains(forbidden), "response leaked {forbidden}");
    }
    // Listing never reconciles or writes.
    assert_eq!(ok(server.app.get_private(&alice.did, "agent-provisioning/v1").await), before);

    assert_eq!(
        server.xrpc.get(UNFINISHED, &[], &bob.auth()).await.ok(),
        json!({"operations": [op("bobop", &format!("bobagent.{HANDLE_DOMAIN}"), "pending")]})
    );

    server.xrpc.post("com.atproto.server.deactivateAccount", &json!({}), &alice.auth()).await.ok();
    assert_eq!(server.xrpc.get(UNFINISHED, &[], &alice.auth()).await.status, 401);
}

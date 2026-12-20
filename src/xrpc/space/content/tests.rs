use super::*;
use crate::agent_mounted_fixture::common::TestServer;
use crate::ratelimit::test_request;

const MARKER: &str = "private-canary";
const KEY: &str = "aaaaaaaaaaaaa";

fn oauth(did: &str, scope: &str) -> Credentials {
    Credentials::OAuth {
        did: did.into(),
        client_id: "https://reader.example/client".into(),
        scopes: crate::oauth::ScopeSet::new(scope),
    }
}

fn scope(did: &str) -> String {
    format!("atproto space:{KIND}?authority={did}&skey=one&collection={COLLECTION}&action=read_self")
}

#[test]
fn mcp_content_scope_is_disjoint() {
    let did = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa";
    let s = scope(did);
    assert!(grant(&oauth(did, &s)).is_some());
    for bad in [
        s.replace(&format!("&collection={COLLECTION}"), ""),
        s.replace(KIND, "ink.fieldnotes.vault"),
        s.replace(COLLECTION, "ink.fieldnotes.page"),
        s.replace(COLLECTION, "ink.fieldnotes.block"),
        s.replace("read_self", "read"),
        s.replace("one", "*"),
        format!("{s} transition:generic"),
    ] {
        assert!(grant(&oauth(did, &bad)).is_none());
    }
}

async fn seed(app: &Arc<App>, did: &str) -> Space {
    let writer = oauth(did, &format!("atproto space:{KIND}?authority={did}&skey=one&action=read_self&manage=create"));
    let input = json!({"spaceType":KIND,"skey":"one","policy":{"$type":"com.atproto.memberspace.policy"}});
    let Json(row) =
        test_request(crate::xrpc::space_policy::create_space(State(app.clone()), Auth(writer), Json(input)))
            .await
            .map_err(|e| e.error)
            .unwrap();
    Space::parse(row["space"].as_str().unwrap()).ok().unwrap()
}

async fn put(app: &Arc<App>, space: &Space, did: &str, collection: &str, key: &str, record: J) -> J {
    let writer = oauth(
        did,
        &format!("atproto space:{KIND}?authority={}&skey=one&collection={collection}&action=create", space.authority),
    );
    let body =
        json!({"space":space.uri,"repo":did,"collection":collection,"rkey":key,"record":record,"validate":false});
    let input = RecordBody::new("com.atproto.space.createRecord", body.to_string().into_bytes());
    let Json(row) =
        test_request(create_record(State(app.clone()), Auth(writer), input)).await.map_err(|e| e.error).unwrap();
    json!({"name":TOOL,"arguments":{"rkey":key,"cid":row["cid"]}})
}

async fn run(app: &App, creds: &Credentials, space: &Space, params: &J) -> J {
    crate::agent_trace::checked(&[MARKER], async {
        let response = call(app, creds, space, &json!(1), params).await;
        assert_eq!(response.headers()[header::CACHE_CONTROL], "private, no-store");
        let bytes = axum::body::to_bytes(response.into_body(), 128 * 1024).await.unwrap();
        let reply: J = serde_json::from_slice(&bytes).unwrap();
        reply["result"].clone()
    })
    .await
}

fn denied(result: J) {
    assert!(
        result == json!({"isError":true,"content":[{"type":"text","text":"Read unavailable."}]}),
        "unexpected error surface"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_content_read_is_bounded_and_silent() {
    let s = TestServer::spawn_with(|c| c.spaces = true).await;
    let did = s.create_account("reader").await.did;
    let app = &s.app;
    let space = seed(app, &did).await;
    let creds = oauth(&did, &scope(&did));
    let doc =
        |text: String| json!({"$type":COLLECTION,"path":"note.md","markdown":text,"createdAt":"2026-01-01T00:00:00Z"});
    let text = format!("{MARKER}{}", "a".repeat(MAX_TEXT - MARKER.len()));
    let params = put(app, &space, &did, COLLECTION, KEY, doc(text.clone())).await;
    assert!(run(app, &creds, &space, &params).await == json!({"content":[{"type":"text","text":text}]}));
    denial_matrix(app, &space, &creds, &params).await;
    let large = put(app, &space, &did, COLLECTION, "bbbbbbbbbbbbb", doc(text + "x")).await;
    denied(run(app, &creds, &space, &large).await);
    for (field, value) in [("cid", json!("z".repeat(59))), ("rkey", json!([KEY, KEY]))] {
        let mut bad = params.clone();
        bad["arguments"][field] = value;
        denied(run(app, &creds, &space, &bad).await);
    }
    let p = app.partition(&did).ok().unwrap();
    p.db.put(state::space_key(&did, &space.sid), b"invalid policy".to_vec()).await.unwrap();
    denied(run(app, &creds, &space, &params).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_content_surface_is_read_only() {
    let did = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa";
    let app = crate::server::build(crate::server::Config {
        mcp_read_did: Some(did.into()),
        dev_mode: false,
        spaces: true,
        public_url: "https://pds.example".into(),
        ..Default::default()
    })
    .await
    .unwrap();
    for (account, allowed) in [(did, true), ("did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", false)] {
        let response = crate::xrpc::repo::pilot::handle(
            State(app.clone()),
            Ok(Auth(oauth(account, &scope(account)))),
            axum::extract::ConnectInfo("192.0.2.1:443".parse().unwrap()),
            HeaderMap::new(),
            axum::Json(json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})),
        )
        .await;
        if allowed {
            let bytes = axum::body::to_bytes(response.into_body(), 4096).await.unwrap();
            let reply: J = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(reply["result"]["tools"].as_array().unwrap().len(), 1);
            assert_eq!(reply["result"]["tools"][0]["name"], TOOL);
        } else {
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
        }
    }
}

// Exercise the real stored row and the final re-read with valid argument shapes.
// Restore each fixture and prove it still works before testing the next denial.
async fn denial_matrix(app: &Arc<App>, space: &Space, creds: &Credentials, params: &J) {
    use crate::xrpc::server::{ctl_changed, TAKEDOWN};
    let owner = &space.authority;
    let p = app.partition(owner).ok().unwrap();
    let baseline = run(app, creds, space, params).await;
    assert!(baseline["content"][0]["text"].as_str().unwrap().starts_with(MARKER));
    let mut accounts = vec![owner.as_str()];
    if creds.did() != Some(owner.as_str()) {
        accounts.push(creds.did().unwrap());
    }
    for did in accounts {
        let part = app.partition(did).ok().unwrap();
        let key = state::account_key(did);
        let original = part.db.get(&key).await.unwrap().unwrap();
        for status in ["deactivated", "takendown"] {
            let mut account: J = serde_json::from_slice(&original).unwrap();
            account["status"] = json!(status);
            part.db.put(&key, serde_json::to_vec(&account).unwrap()).await.unwrap();
            denied(run(app, creds, space, params).await);
            part.db.put(&key, original.clone()).await.unwrap();
            assert!(run(app, creds, space, params).await == baseline);
        }
    }
    let path = format!("{COLLECTION}/{KEY}");
    let td = state::private_key(owner, &format!("{TAKEDOWN}{}", takedown_name(&space.sid, &path)));
    p.db.put(&td, b"{}".to_vec()).await.unwrap();
    ctl_changed(app, owner);
    denied(run(app, creds, space, params).await);
    p.db.delete(&td).await.unwrap();
    ctl_changed(app, owner);
    assert!(run(app, creds, space, params).await == baseline);

    let policy_key = state::space_key(owner, &space.sid);
    let original = p.db.get(&policy_key).await.unwrap().unwrap();
    let mut row = crate::space::rows::SpaceRow::decode(&original).unwrap();
    let Policy::Member { allowed_apps, .. } = &mut row.policy else { panic!("expected memberspace") };
    *allowed_apps = Some(vec!["https://other.example/client".into()]);
    p.db.put(&policy_key, row.encode()).await.unwrap();
    denied(run(app, creds, space, params).await);
    p.db.put(&policy_key, original).await.unwrap();
    assert!(run(app, creds, space, params).await == baseline);

    let record_key = state::space_record_key(owner, &space.sid, &path);
    let document = p.db.get(&record_key).await.unwrap().unwrap();
    let alt = "ddddddddddddd";
    put(app, space, owner, COLLECTION, alt, json!({"$type":COLLECTION,"markdown":"changed"})).await;
    let replacement =
        p.db.get(state::space_record_key(owner, &space.sid, &format!("{COLLECTION}/{alt}"))).await.unwrap().unwrap();
    let changed = std::cell::Cell::new(false);
    let result = read(app, creds, space, params, async {
        p.db.put(&record_key, replacement).await.unwrap();
        changed.set(true);
    })
    .await;
    assert!(changed.get() && result.is_none());
    p.db.put(&record_key, document.clone()).await.unwrap();
    assert!(run(app, creds, space, params).await == baseline);

    // A real FieldNotes row under its own collection must be inaccessible.
    // Also inject its matching CID and bytes under the expected document path
    // to reach the stored $type check, even with a valid Markdown field.
    for collection in ["ink.fieldnotes.page", "ink.fieldnotes.block"] {
        let foreign = put(app, space, owner, collection, KEY, json!({"$type":collection,"markdown":MARKER})).await;
        let bytes =
            p.db.get(state::space_record_key(owner, &space.sid, &format!("{collection}/{KEY}")))
                .await
                .unwrap()
                .unwrap();
        let mut request = params.clone();
        request["arguments"]["cid"] = foreign["arguments"]["cid"].clone();
        denied(run(app, creds, space, &request).await);
        p.db.put(&record_key, bytes).await.unwrap();
        denied(run(app, creds, space, &request).await);
        p.db.put(&record_key, document.clone()).await.unwrap();
        assert!(run(app, creds, space, params).await == baseline);
    }
}

#[cfg(feature = "mcp-shared-document")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_content_shared_rechecks_membership_and_fails_closed() {
    let s = TestServer::spawn_with(|c| c.spaces = true).await;
    let owner = s.create_account("owner").await.did;
    let member = s.create_account("member").await.did;
    let app = &s.app;
    let space = seed(app, &owner).await;
    let scope = scope(&owner).replace("read_self", "read");
    let creds = oauth(&member, &scope);
    assert_eq!(grant(&creds).unwrap().uri, space.uri);
    assert_eq!(list(&space, &member)["tools"][0]["name"], SHARED);
    let mut params = put(app, &space, &owner, COLLECTION, KEY, json!({"$type":COLLECTION,"markdown":MARKER})).await;
    params["name"] = json!(SHARED);
    denied(run(app, &creds, &space, &params).await);
    let p = app.partition(&owner).ok().unwrap();
    let k = state::space_member_key(&owner, &space.sid, &member);
    let membership = |read| crate::space::rows::MemberRow { read, write: false }.encode();
    p.db.put(&k, membership(true)).await.unwrap();
    assert!(run(app, &creds, &space, &params).await == json!({"content":[{"type":"text","text":MARKER}]}));
    denial_matrix(app, &space, &creds, &params).await;
    for (field, value) in [("rkey", json!([KEY, KEY])), ("author", json!(member))] {
        let mut bad = params.clone();
        bad["arguments"][field] = value;
        denied(run(app, &creds, &space, &bad).await);
    }
    let mut big = put(
        app,
        &space,
        &owner,
        COLLECTION,
        "ccccccccccccc",
        json!({"$type":COLLECTION,"markdown":MARKER.repeat(2048)}),
    )
    .await;
    big["name"] = json!(SHARED);
    denied(run(app, &creds, &space, &big).await);
    let removed = std::cell::Cell::new(false);
    let result = read(app, &creds, &space, &params, async {
        p.db.delete(&k).await.unwrap();
        removed.set(true);
    })
    .await;
    assert!(removed.get() && result.is_none());
    for value in [membership(false), Bytes::from_static(b"corrupt")] {
        p.db.put(&k, value).await.unwrap();
        denied(run(app, &creds, &space, &params).await);
    }
    p.db.delete(&k).await.unwrap();
    denied(run(app, &creds, &space, &params).await);
}

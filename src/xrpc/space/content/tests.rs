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
    let large = put(app, &space, &did, COLLECTION, "bbbbbbbbbbbbb", doc(text + "x")).await;
    denied(run(app, &creds, &space, &large).await);
    for (field, value) in [
        ("cid", json!("z".repeat(59))),
        ("rkey", json!([KEY, KEY])),
        ("collection", json!("ink.fieldnotes.page")),
        ("collection", json!("ink.fieldnotes.block")),
    ] {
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

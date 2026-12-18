//! Stateless public record MCP. Only the local development mode supports writes.
use super::*;

fn error(id: &J, code: i32, message: &str) -> Response {
    Json(json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})).into_response()
}

fn tool(name: &str, description: &str, create: bool) -> J {
    let mut schema = json!({"type":"object","additionalProperties":false,
        "properties":{"collection":{"type":"string"},"rkey":{"type":"string"}},
        "required":["collection","rkey"]});
    if create {
        schema["properties"]["record"] = json!({"type":"object"});
        schema["required"] = json!(["collection", "rkey", "record"]);
    }
    json!({"name":name,"description":description,"inputSchema":schema})
}

pub(in crate::xrpc) async fn metadata(
    State(app): AppState,
    axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<std::net::SocketAddr>,
) -> Response {
    if app.config.mcp_read_did.is_none() && !peer.ip().is_loopback() {
        return StatusCode::FORBIDDEN.into_response();
    }
    let issuer = app.public_url.trim_end_matches('/');
    Json(json!({"resource":format!("{issuer}/mcp"),"authorization_servers":[issuer],"scopes_supported":["atproto"]}))
        .into_response()
}

pub(in crate::xrpc) async fn handle(
    State(app): AppState,
    auth: Result<Auth, XrpcError>,
    axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
    axum::Json(req): axum::Json<J>,
) -> Response {
    let allowed = app.config.mcp_read_did.as_deref();
    if (allowed.is_none() && !peer.ip().is_loopback()) || headers.contains_key(header::ORIGIN) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let resource = format!("{}/.well-known/oauth-protected-resource/mcp", app.public_url.trim_end_matches('/'));
    let Auth(creds) = match auth {
        Ok(auth) => auth,
        Err(e) if headers.contains_key(header::AUTHORIZATION) => return e.into_response(),
        Err(_) => {
            return (
                StatusCode::UNAUTHORIZED,
                [(header::WWW_AUTHENTICATE, format!("DPoP resource_metadata=\"{resource}\", scope=\"atproto\""))],
                Json(json!({"error":"invalid_token"})),
            )
                .into_response()
        }
    };
    let Credentials::OAuth { did, scopes, .. } = &creds else { return StatusCode::FORBIDDEN.into_response() };
    if allowed.is_some_and(|expected| expected != did || !scopes.identity_only()) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let read_only = allowed.is_some() || !app.config.dev_mode;
    let id = &req["id"];
    if req["jsonrpc"] != "2.0" || !req["method"].is_string() {
        return error(&J::Null, -32600, "Invalid request");
    }
    if req.get("id").is_none() {
        return StatusCode::ACCEPTED.into_response();
    }
    if !id.is_string() && !id.is_i64() {
        return error(&J::Null, -32600, "Invalid request ID");
    }
    let result = match req["method"].as_str().unwrap() {
        "initialize" => json!({"protocolVersion":"2025-11-25","capabilities":{"tools":{}},
            "serverInfo":{"name":"vlpds-record-pilot","version":env!("CARGO_PKG_VERSION")}}),
        "ping" => json!({}),
        "tools/list" if read_only => json!({"tools":[tool("get_record","Read your own public record.",false)]}),
        "tools/list" => json!({"tools":[tool("get_record","Read your own public record.",false),
            tool("create_record","Create a public record in your repository. Reuse the same key on retry.",true)]}),
        "tools/call" => {
            let params = &req["params"];
            let a = &params["arguments"];
            let invalid = || error(id, -32602, "Invalid record arguments");
            let (Some(collection), Some(rkey)) = (a["collection"].as_str(), a["rkey"].as_str()) else {
                return invalid();
            };
            if check_path(collection, Some(rkey)).is_err() {
                return invalid();
            }
            let count = a.as_object().map_or(0, |o| o.len());
            let output = match params["name"].as_str() {
                Some("create_record")
                    if !read_only && count == 3 && a["record"].is_object() && a["record"]["$type"] == collection =>
                {
                    if creds.need_repo(collection, "create").is_err() {
                        let challenge = format!(
                            "DPoP resource_metadata=\"{resource}\", error=\"insufficient_scope\", scope=\"atproto repo:{collection}?action=create\""
                        );
                        return (
                            StatusCode::FORBIDDEN,
                            [(header::WWW_AUTHENTICATE, challenge)],
                            Json(json!({"error":"insufficient_scope"})),
                        )
                            .into_response();
                    }
                    let body = json!({"repo":did,"collection":collection,"rkey":rkey,"record":a["record"]});
                    let input = RecordBody::new("com.atproto.repo.createRecord", body.to_string().into_bytes());
                    create_record(State(app), Auth(creds), input).await.ok().map(|Json(j)| j)
                }
                Some("get_record") if count == 2 => {
                    let q =
                        GetRecordQ { repo: did.clone(), collection: collection.into(), rkey: rkey.into(), cid: None };
                    let uri = axum::http::Uri::from_static("/xrpc/com.atproto.repo.getRecord");
                    match get_record(State(app), MaybeAuth(Some(creds)), HeaderMap::new(), uri, Query(q)).await {
                        Ok(resp) if resp.status().is_success() => axum::body::to_bytes(resp.into_body(), 2_000_000)
                            .await
                            .ok()
                            .and_then(|b| serde_json::from_slice(&b).ok()),
                        _ => None,
                    }
                }
                _ => return invalid(),
            };
            match output {
                Some(j) => json!({"content":[{"type":"text","text":j.to_string()}],"structuredContent":j}),
                None => {
                    json!({"isError":true,"content":[{"type":"text","text":"Record operation failed. Check the key and permissions before retrying."}]})
                }
            }
        }
        _ => return error(id, -32601, "Method not found"),
    };
    Json(json!({"jsonrpc":"2.0","id":id,"result":result})).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    const DID: &str = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa";

    async fn request(app: &Arc<App>, did: &str, scope: &str, method: &str, params: J) -> (StatusCode, J) {
        let creds = Credentials::OAuth {
            did: did.into(),
            client_id: "https://client.example/metadata".into(),
            scopes: crate::oauth::ScopeSet::new(scope),
        };
        let response = handle(
            State(app.clone()),
            Ok(Auth(creds)),
            axum::extract::ConnectInfo("192.0.2.1:4567".parse().unwrap()),
            HeaderMap::new(),
            axum::Json(json!({"id":1,"jsonrpc":"2.0","method":method,"params":params})),
        )
        .await;
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 8192).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or(J::Null))
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn mcp_read_policy() {
        let mut cfg = crate::server::Config { mcp_read_did: Some(DID.into()), ..Default::default() };
        assert!(crate::server::build(cfg.clone()).await.is_err());
        cfg.dev_mode = false;
        assert!(crate::server::build(cfg.clone()).await.is_err());
        cfg.public_url = "https://pds.example".into();
        let app = crate::server::build(cfg).await.unwrap();
        for (did, scope) in [
            ("did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", "atproto"),
            (DID, "atproto transition:generic"),
            (DID, "atproto repo:app.bsky.feed.post?action=create"),
        ] {
            assert_eq!(request(&app, did, scope, "tools/list", J::Null).await.0, StatusCode::FORBIDDEN);
        }
        let (status, list) = request(&app, DID, "atproto", "tools/list", J::Null).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 1);
        assert_eq!(list["result"]["tools"][0]["name"], "get_record");
        let write = json!({"name":"create_record","arguments":{"collection":"app.bsky.feed.post","rkey":"3jzfcijpj2z2a","record":{"$type":"app.bsky.feed.post"}}});
        let (status, refused) = request(&app, DID, "atproto", "tools/call", write).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(refused["error"]["code"], -32602);
    }
}

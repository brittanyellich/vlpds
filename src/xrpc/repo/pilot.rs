//! Development-only, stateless MCP subset for the owner's public repository.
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
    if !peer.ip().is_loopback() {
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
    if !peer.ip().is_loopback() || headers.contains_key(header::ORIGIN) {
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
    let Credentials::OAuth { did, .. } = &creds else { return StatusCode::FORBIDDEN.into_response() };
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
                    if count == 3 && a["record"].is_object() && a["record"]["$type"] == collection =>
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

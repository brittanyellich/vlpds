//! Explicit loopback startup profile for the isolated EXP-711 PDS.

use serde::Deserialize;
use std::{collections::HashMap, net::SocketAddr, path::PathBuf};
use vlpds::{
    oauth::client::{PreviewClient, PREVIEW_CALLBACK, PREVIEW_CLIENT_PATH, PREVIEW_LOGIN_CLIENT_PATH},
    xrpc::{
        agent_chat::{credentials, oauth_client::LoopbackOAuth},
        agent_dispatch::Binding,
        agent_grant_recovery::http::Mount,
    },
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Profile {
    pub recovery_listen: SocketAddr,
    storage: Option<Storage>,
    #[serde(default)]
    rehearsal_storage: bool,
    pub wrapping_key_file: Option<PathBuf>,
    issuer: String,
    mcp_resource_path: Option<String>,
    dispatch_signer: Option<String>,
    enrollment_redirect: Option<String>,
    https_enrollment: Option<HttpsEnrollment>,
    service_token_file: Option<PathBuf>,
    bindings: HashMap<String, Binding>,
    #[serde(default)]
    shared_participants: HashMap<String, Vec<Binding>>,
    #[serde(default)]
    draft_rooms: bool,
    draft_room_pilot: Option<DraftRoomPilot>,
    #[serde(default)]
    setup_dispatch: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct DraftRoomPilot {
    owner: String,
    agents: [String; 2],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct HttpsEnrollment {
    pds_issuer: String,
    fixture_tls: Option<FixtureTls>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct FixtureTls {
    ca_file: PathBuf,
    listener: SocketAddr,
    plc_origin: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Storage {
    endpoint: String,
    bucket: String,
    access_key_file: PathBuf,
    secret_key_file: PathBuf,
}

impl Profile {
    pub fn load(path: &std::path::Path, listen: &str) -> anyhow::Result<Self> {
        let profile: Self = serde_json::from_slice(&std::fs::read(path)?)?;
        let public: SocketAddr = listen.parse()?;
        anyhow::ensure!(
            !profile.rehearsal_storage
                && public.ip().is_loopback()
                && profile.recovery_listen.ip().is_loopback()
                && public != profile.recovery_listen,
            "EXP-711 requires separate loopback PDS and recovery listeners"
        );
        anyhow::ensure!(
            profile
                .storage
                .as_ref()
                .is_some_and(|s| s.access_key_file.is_absolute() && s.secret_key_file.is_absolute())
                && profile.wrapping_key_file.as_ref().is_some_and(|p| p.is_absolute())
                && profile.service_token_file.as_ref().is_some_and(|p| p.is_absolute()),
            "EXP-711 profile paths must be absolute"
        );
        profile.validate()
    }

    pub fn production(raw: &str, args: &crate::Args) -> anyhow::Result<Self> {
        let profile: Self = serde_json::from_str(raw)?;
        let public: SocketAddr = args.listen.parse()?;
        // Cloudflare forwards container traffic over its private network interface.
        anyhow::ensure!(
            args.public_url == "https://pds.crate.social"
                && profile.issuer == "https://chat.crate.social"
                && profile.mcp_resource_path.as_deref() == Some("/mcp/v1")
                && profile.enrollment_redirect.as_deref() == Some("https://pds.crate.social/exp711/spaces-callback")
                && profile.https_enrollment.as_ref().is_some_and(|config| config.fixture_tls.is_none())
                && profile.recovery_listen == SocketAddr::from(([0, 0, 0, 0], 2584))
                && public.port() != profile.recovery_listen.port()
                && profile.storage.is_none()
                && profile.wrapping_key_file.is_none()
                && profile.service_token_file.is_none()
                && !args.dev_mode
                && !args.memory,
            "Expected an exact production Chat profile with inherited PDS storage and keys"
        );
        let endpoint = reqwest::Url::parse(&args.s3_endpoint)?;
        anyhow::ensure!(
            endpoint.scheme() == "https"
                && endpoint.origin().ascii_serialization() == args.s3_endpoint
                && endpoint.host_str().is_some_and(|host| {
                    host.strip_suffix(".r2.cloudflarestorage.com")
                        .is_some_and(|id| id.len() == 32 && id.bytes().all(|c| c.is_ascii_hexdigit()))
                })
                && args.s3_region == "auto",
            "Chat requires a Cloudflare R2 account endpoint in the auto region"
        );
        let expected = if profile.rehearsal_storage {
            ("exp713-chat-rehearsal", "exp713-chat-rehearsal")
        } else {
            ("crate-pds", "crate")
        };
        anyhow::ensure!(
            (args.s3_bucket.as_str(), args.prefix.as_str()) == expected,
            "Chat storage does not match the selected profile"
        );
        profile.https_client(&args.public_url)?;
        profile.validate()
    }

    fn validate(self) -> anyhow::Result<Self> {
        let profile = self;
        for (owner, binding) in &profile.bindings {
            anyhow::ensure!(
                vlatproto::syntax::valid_did(owner)
                    && vlatproto::syntax::valid_did(&binding.agent)
                    && vlatproto::syntax::parse_space_uri(&binding.space)
                        .is_some_and(|space| space.authority == owner && space.record.is_none()),
                "Invalid EXP-711 owner binding"
            );
        }
        let production_issuer = profile.issuer == "https://chat.crate.social";
        let fixture_issuer = profile.https_enrollment.as_ref().is_some_and(|config| config.fixture_tls.is_some())
            && reqwest::Url::parse(&profile.issuer).is_ok_and(|url| url.host_str() == Some("127.0.0.1"));
        let hosted_preview_issuer = profile.issuer == "https://mcp-preview.crate.social"
            && profile.https_enrollment.as_ref().is_some_and(|config| {
                config.pds_issuer == "https://pds-mcp-preview.crate.social" && config.fixture_tls.is_none()
            });
        if let Some(pilot) = &profile.draft_room_pilot {
            anyhow::ensure!(
                production_issuer
                    && profile.draft_rooms
                    && vlatproto::syntax::valid_did(&pilot.owner)
                    && pilot.agents.iter().all(|agent| vlatproto::syntax::valid_did(agent) && agent != &pilot.owner)
                    && pilot.agents[0] != pilot.agents[1],
                "Chat pilot requires a distinct owner and two agents"
            );
        }
        if profile.setup_dispatch {
            anyhow::ensure!(
                (hosted_preview_issuer || fixture_issuer)
                    && profile.draft_rooms
                    && profile.mcp_resource_path.as_deref() == Some("/mcp/v1"),
                "Setup dispatch requires an isolated versioned draft-room profile"
            );
        }
        match profile.mcp_resource_path.as_deref() {
            None if !production_issuer => {}
            Some("/mcp/v1") if production_issuer || fixture_issuer || hosted_preview_issuer => {
                anyhow::ensure!(
                    profile.dispatch_signer.is_some() && profile.https_enrollment.is_some(),
                    "Versioned MCP requires a signed HTTPS profile"
                );
            }
            _ => anyhow::bail!("Invalid MCP resource path for this issuer"),
        }
        if profile.draft_rooms || !profile.shared_participants.is_empty() {
            anyhow::ensure!(
                profile.dispatch_signer.is_some() && profile.https_enrollment.is_some(),
                "EXP-711 shared dispatch requires a signer and isolated HTTPS enrollment"
            );
            let issuer = reqwest::Url::parse(&profile.issuer)?;
            anyhow::ensure!(
                issuer.scheme() == "https" && issuer.origin().ascii_serialization() == profile.issuer,
                "EXP-711 shared dispatch requires a canonical HTTPS issuer"
            );
        }
        for (owner, participants) in &profile.shared_participants {
            let legacy = profile.bindings.get(owner);
            anyhow::ensure!(
                (1..=16).contains(&participants.len())
                    && participants.iter().all(|binding| {
                        legacy.is_some_and(|configured| configured.space == binding.space)
                            && binding.agent != *owner
                            && vlatproto::syntax::valid_did(&binding.agent)
                    }),
                "Invalid EXP-711 shared participants"
            );
        }
        Ok(profile)
    }

    pub fn check_hardened(&self, args: &crate::Args) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.https_enrollment.is_some() && self.https_client(&args.public_url)?.is_some(),
            "Hardened EXP-711 requires isolated HTTPS enrollment"
        );
        anyhow::ensure!(
            args.admin_listen.is_none() && args.admin_proxy_header.is_none(),
            "Hardened EXP-711 does not expose an admin listener or trust admin proxy headers"
        );
        let files = [
            ("--jwt-secret-file", &args.jwt_secret_file),
            ("--admin-token-file", &args.admin_token_file),
            ("--internal-token-file", &args.internal_token_file),
            ("--plc-rotation-key-file", &args.plc_rotation_key_file),
        ];
        for (flag, path) in files {
            anyhow::ensure!(
                path.as_ref().is_some_and(|path| path.is_absolute()),
                "Hardened EXP-711 requires an absolute preview-only {flag}"
            );
        }
        let bridge = std::fs::read_to_string(
            self.service_token_file.as_ref().ok_or_else(|| anyhow::anyhow!("Missing preview service token file"))?,
        )?;
        let bridge = bridge.trim_end();
        for secret in [&args.jwt_secret, &args.admin_token, &args.internal_token] {
            anyhow::ensure!(secret.as_deref() != Some(bridge), "EXP-711 bridge token must be distinct");
        }
        let plc = reqwest::Url::parse(&args.plc_url)?;
        anyhow::ensure!(
            plc.scheme() == "https" || self.is_local_tls_fixture(&args.plc_url),
            "Hardened EXP-711 requires HTTPS PLC outside a pinned local TLS fixture"
        );
        Ok(())
    }

    pub fn is_local_tls_fixture(&self, plc_url: &str) -> bool {
        self.https_enrollment.as_ref().and_then(|https| https.fixture_tls.as_ref()).is_some_and(|tls| {
            tls.listener.ip().is_loopback()
                && tls.plc_origin.as_deref() == Some(plc_url)
                && reqwest::Url::parse(plc_url).is_ok_and(|url| {
                    url.scheme() == "http"
                        && url.host_str() == Some("127.0.0.1")
                        && url.port().is_some()
                        && url.origin().ascii_serialization() == plc_url
                        && url.username().is_empty()
                        && url.password().is_none()
                })
        })
    }

    pub fn store(&self) -> anyhow::Result<Option<vlsync_store::store::S3Config>> {
        let Some(storage) = &self.storage else { return Ok(None) };
        let endpoint = reqwest::Url::parse(&storage.endpoint)?;
        anyhow::ensure!(
            endpoint.scheme() == "http"
                && endpoint.host_str() == Some("127.0.0.1")
                && endpoint.port().is_some()
                && endpoint.origin().ascii_serialization() == storage.endpoint
                && storage.bucket.starts_with("exp711-"),
            "EXP-711 requires an explicit loopback S3 endpoint and an exp711-* bucket"
        );
        Ok(Some(vlsync_store::store::S3Config {
            endpoint: storage.endpoint.clone(),
            bucket: storage.bucket.clone(),
            access_key: std::fs::read_to_string(&storage.access_key_file)?.trim_end().into(),
            secret_key: std::fs::read_to_string(&storage.secret_key_file)?.trim_end().into(),
            region: "us-east-1".into(),
        }))
    }

    pub fn schedule_cleanup(&self, app: std::sync::Arc<vlpds::xrpc::App>) -> tokio::task::JoinHandle<()> {
        let bindings: Vec<_> = self
            .bindings
            .iter()
            .map(|(owner, binding)| (owner.clone(), binding.clone()))
            .chain(self.shared_participants.values().flatten().map(|binding| (binding.agent.clone(), binding.clone())))
            .collect();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tick.tick().await;
                for (subject, binding) in &bindings {
                    let result = match vlpds::xrpc::agent_chat::rotation::Rotation::new(&app, subject, binding) {
                        Ok(rotation) => rotation.drain_local_retirements(16).await,
                        Err(error) => Err(error),
                    };
                    if result.is_err() {
                        tracing::warn!("EXP-711 retirement scan deferred");
                    }
                }
            }
        })
    }

    pub fn https_client(&self, origin: &str) -> anyhow::Result<Option<PreviewClient>> {
        let Some(https) = &self.https_enrollment else { return Ok(None) };
        anyhow::ensure!(
            https.pds_issuer == origin && origin != self.issuer && self.dispatch_signer.is_some(),
            "EXP-711 HTTPS issuer must match the isolated PDS public URL and differ from the MCP issuer"
        );
        let redirect = self
            .enrollment_redirect
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("Missing preview enrollment callback"))?;
        let mut scopes = std::collections::BTreeSet::from(["atproto".to_owned()]);
        for binding in self.bindings.values().chain(self.shared_participants.values().flatten()) {
            let scope = credentials::requested_scope(binding)
                .ok_or_else(|| anyhow::anyhow!("Invalid scoped preview binding"))?;
            scopes.extend(scope.split_whitespace().map(str::to_owned));
        }
        let client = PreviewClient::new(origin, redirect, scopes.into_iter().collect::<Vec<_>>().join(" "))?;
        let client = if self.draft_rooms { client.with_draft_rooms() } else { client };
        Ok(Some(match &self.draft_room_pilot {
            Some(pilot) => client.with_draft_room_participants(pilot.owner.clone(), pilot.agents.to_vec()),
            None => client,
        }))
    }

    fn transport(&self, origin: &str) -> anyhow::Result<LoopbackOAuth> {
        let Some(https) = &self.https_enrollment else { return LoopbackOAuth::new(origin) };
        if let Some(tls) = &https.fixture_tls {
            anyhow::ensure!(tls.ca_file.is_absolute(), "Expected absolute isolated TLS fixture CA path");
            let ca = reqwest::Certificate::from_pem(&std::fs::read(&tls.ca_file)?)?;
            return LoopbackOAuth::https(origin, Some(ca), Some(tls.listener));
        }
        LoopbackOAuth::https(origin, None, None)
    }

    fn resource(&self) -> String {
        format!("{}{}", self.issuer, self.mcp_resource_path.as_deref().unwrap_or("/mcp"))
    }

    pub fn rooms(&self, origin: &str) -> anyhow::Result<Option<vlpds::xrpc::agent_chat::browser_rooms::Mount>> {
        if !self.draft_rooms {
            return Ok(None);
        }
        let mount = vlpds::xrpc::agent_chat::browser_rooms::Mount::new(
            &self.issuer,
            &self.resource(),
            self.transport(origin)?,
            Vec::new(),
        )?;
        Ok(Some(mount.with_room_setup()))
    }

    pub fn dispatch(
        &self,
        origin: &str,
        rooms: Option<vlpds::xrpc::agent_chat::browser_rooms::Mount>,
    ) -> anyhow::Result<Option<vlpds::xrpc::agent_dispatch_route::Mount>> {
        self.dispatch_signer
            .as_deref()
            .map(|signer| {
                use vlpds::xrpc::agent_dispatch_route::Mount;
                let oauth = self.transport(origin)?;
                let mount = if rooms.is_none() && self.shared_participants.is_empty() {
                    Mount::preview_runtime(signer, &self.issuer, &self.resource(), oauth)
                } else {
                    Mount::shared_preview_runtime_with_rooms(signer, &self.issuer, &self.resource(), oauth, rooms)
                }?;
                if self.setup_dispatch {
                    mount.with_setup_dispatch()
                } else {
                    Ok(mount)
                }
            })
            .transpose()
    }

    pub fn recovery(
        &self,
        origin: &str,
        client: Option<&PreviewClient>,
        production_token: Option<&str>,
    ) -> anyhow::Result<Mount> {
        let token = match &self.service_token_file {
            Some(path) => zeroize::Zeroizing::new(std::fs::read_to_string(path)?),
            None => zeroize::Zeroizing::new(
                production_token.ok_or_else(|| anyhow::anyhow!("Missing production Chat bridge reference"))?.to_owned(),
            ),
        };
        let bindings = self.bindings.clone();
        let mount = Mount::new_with_resource(&self.issuer, &self.resource(), token.trim_end(), move |owner| {
            bindings.get(owner).cloned()
        })?;
        let participants = self.shared_participants.clone();
        let mount = mount.with_participants(move |owner| participants.get(owner).cloned().unwrap_or_default());
        let mount = if self.draft_rooms { mount.with_setup_participants() } else { mount };
        let mount = if self.setup_dispatch { mount.with_setup_grants()? } else { mount };
        if let Some(client) = client {
            return Ok(mount.with_https_enrollment(client, self.transport(origin)?));
        }
        match &self.enrollment_redirect {
            Some(redirect) => mount.with_enrollment(redirect.clone()),
            None => Ok(mount),
        }
    }
}

#[derive(Deserialize)]
struct Callback {
    code: String,
    state: String,
    iss: String,
}

impl Profile {
    pub fn callback(&self, pds_origin: &str, client: Option<&PreviewClient>) -> anyhow::Result<axum::Router> {
        use axum::{
            extract::Query,
            response::{Html, IntoResponse},
            routing::get,
        };
        if self.dispatch_signer.is_none() {
            return Ok(axum::Router::new());
        }
        let mut router = axum::Router::new();
        if let Some(client) = client {
            let metadata = client.metadata();
            let identity = client.identity().metadata();
            router = router
                .route(PREVIEW_CLIENT_PATH, get(move || async move { axum::Json(metadata) }))
                .route(PREVIEW_LOGIN_CLIENT_PATH, get(move || async move { axum::Json(identity) }));
        }
        anyhow::ensure!(
            self.enrollment_redirect.as_deref() == Some(format!("{pds_origin}{PREVIEW_CALLBACK}").as_str()),
            "EXP-711 chat requires the exact PDS callback URI"
        );
        let relay = reqwest::Url::parse(&format!("{}/spaces-callback", self.issuer))?;
        let issuer = pds_origin.to_owned();
        let draft_rooms = self.draft_rooms;
        Ok(router.route(
            PREVIEW_CALLBACK,
            get(move |Query(input): Query<Callback>| async move {
                if input.iss != issuer
                    || ![&input.code, &input.state].iter().all(|value| {
                        !value.is_empty()
                            && value.len() <= 512
                            && value
                                .bytes()
                                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
                    })
                {
                    return Err(axum::http::StatusCode::BAD_REQUEST);
                }
                if let Some(room_state) = input.state.strip_prefix("room.") {
                    if !draft_rooms {
                        return Err(axum::http::StatusCode::BAD_REQUEST);
                    }
                    let (operation, nonce) = room_state.split_once('.').ok_or(axum::http::StatusCode::BAD_REQUEST)?;
                    if operation.is_empty()
                        || operation.len() > 64
                        || !operation.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
                        || nonce.len() != 43
                        || !nonce.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
                    {
                        return Err(axum::http::StatusCode::BAD_REQUEST);
                    }
                    let mut target =
                        reqwest::Url::parse(&format!("{issuer}/account/group-chat/chat-consent/{operation}"))
                            .map_err(|_| axum::http::StatusCode::BAD_REQUEST)?;
                    target
                        .query_pairs_mut()
                        .append_pair("code", &input.code)
                        .append_pair("state", &input.state)
                        .append_pair("iss", &issuer);
                    let fragment = target.query().map(str::to_owned);
                    target.set_query(None);
                    target.set_fragment(fragment.as_deref());
                    return Ok((
                        [("cache-control", "no-store"), ("referrer-policy", "no-referrer")],
                        axum::response::Redirect::to(target.as_str()),
                    )
                        .into_response());
                }
                Ok((
                    [
                        ("cache-control", "no-store".to_owned()),
                        ("referrer-policy", "origin".to_owned()),
                        (
                            "content-security-policy",
                            format!(
                                "default-src 'none'; form-action {}; frame-ancestors 'none'; base-uri 'none'",
                                relay.origin().ascii_serialization()
                            ),
                        ),
                    ],
                    Html(format!(
                        r#"<!doctype html><meta charset="utf-8"><title>Return to Spaces preview</title>
<form method="post" action="{relay}">
<input type="hidden" name="code" value="{}">
<input type="hidden" name="state" value="{}">
<input type="hidden" name="issuer" value="{issuer}">
<button>Return to Spaces preview</button>
</form>"#,
                        input.code, input.state
                    )),
                )
                    .into_response())
            }),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{header, Request, StatusCode};
    use tower::ServiceExt;

    #[tokio::test]
    async fn draft_callback_returns_to_room_with_fragment() {
        let origin = "https://pds.example";
        let mut profile: Profile = serde_json::from_value(serde_json::json!({
            "recoveryListen": "127.0.0.1:12345",
            "storage": {
                "endpoint": "https://storage.example",
                "bucket": "unused",
                "accessKeyFile": "/unused",
                "secretKeyFile": "/unused"
            },
            "wrappingKeyFile": "/unused",
            "issuer": "https://chat.example",
            "dispatchSigner": "did:example:signer",
            "enrollmentRedirect": format!("{origin}{PREVIEW_CALLBACK}"),
            "serviceTokenFile": "/unused",
            "bindings": {},
            "draftRooms": true
        }))
        .unwrap();
        let private_space = "at:space/did:plc:abcdefghijklmnopqrstuvwx/com.example.mcpchat/privateroom";
        let scope = credentials::requested_scope(&Binding {
            agent: "did:plc:abcdefghijklmnopqrstuvwx".into(),
            space: private_space.into(),
        })
        .unwrap();
        let callback = format!("{origin}{PREVIEW_CALLBACK}");
        let client = PreviewClient::new(origin, &callback, scope).unwrap();
        let router = profile.callback(origin, Some(&client)).unwrap();
        for path in [PREVIEW_CLIENT_PATH, PREVIEW_LOGIN_CLIENT_PATH] {
            let response = router
                .clone()
                .oneshot(Request::builder().uri(path).body(axum::body::Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let body = axum::body::to_bytes(response.into_body(), 4096).await.unwrap();
            let metadata: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(metadata["scope"], "atproto");
            assert_eq!(metadata["redirect_uris"], serde_json::json!([callback]));
            assert!(!String::from_utf8_lossy(&body).contains("privateroom"));
        }
        let nonce = "a".repeat(43);
        let request = |state: &str, issuer: &str| {
            let mut target = reqwest::Url::parse(&format!("{origin}{PREVIEW_CALLBACK}")).unwrap();
            target
                .query_pairs_mut()
                .append_pair("code", "test-code")
                .append_pair("state", state)
                .append_pair("iss", issuer);
            Request::builder().uri(target.as_str()).body(axum::body::Body::empty()).unwrap()
        };
        let state = format!("room.draft1.{nonce}");
        let response = router.clone().oneshot(request(&state, origin)).await.unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let target = reqwest::Url::parse(response.headers()[header::LOCATION].to_str().unwrap()).unwrap();
        assert_eq!(target.origin().ascii_serialization(), origin);
        assert_eq!(target.path(), "/account/group-chat/chat-consent/draft1");
        assert!(target.query().is_none());
        let fragment = target.fragment().unwrap();
        assert!(fragment.contains("code=test-code"));
        assert!(fragment.contains(&format!("state={state}")));
        for (state, issuer) in
            [("room.draft1.short", origin), ("room...bad", origin), (&state, "https://other.example")]
        {
            assert_eq!(router.clone().oneshot(request(state, issuer)).await.unwrap().status(), StatusCode::BAD_REQUEST);
        }

        profile.draft_rooms = false;
        let legacy = profile.callback(origin, None).unwrap();
        let response = legacy.clone().oneshot(request(&state, origin)).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let response = legacy.oneshot(request("mcp-existing", origin)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 4096).await.unwrap();
        let page = std::str::from_utf8(&body).unwrap();
        assert!(page.contains("action=\"https://chat.example/spaces-callback\""));
        assert!(page.contains("name=\"state\" value=\"mcp-existing\""));
    }
}

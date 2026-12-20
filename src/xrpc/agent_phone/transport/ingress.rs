//! Explicit embedding only. No default startup listener or proxy.
use super::*;

impl PrivateProof {
    /// Return only the owner routes for the account service. The caller must
    /// supervise the separate local listener and stop serving on its failure.
    pub async fn mount(
        self,
        app: Arc<App>,
        path: &std::path::Path,
        adapter_uid: u32,
        adapter_gid: u32,
    ) -> std::io::Result<(Router, impl std::future::Future<Output = std::io::Result<()>> + Send + 'static)> {
        let refused = || std::io::Error::new(std::io::ErrorKind::PermissionDenied, "invalid proof mount");
        let service = tokio::net::UnixStream::pair()?.0.peer_cred()?.uid();
        if adapter_uid == service || adapter_uid == 0 || adapter_gid == 0 || !app.config.rate_limits_enabled {
            return Err(refused());
        }
        let c = Arc::new(self.controller(&app).map_err(|_| refused())?);
        let socket = ProofSocket::bind(path, adapter_gid).await?;
        let account = c
            .clone()
            .review_routes()
            .with_state(app.clone())
            .layer(axum::middleware::from_fn_with_state(app.ratelimit.clone(), crate::ratelimit::layer));
        Ok((crate::server::public_boundary(account), c.serve_authenticated_proof(app, socket, adapter_uid)))
    }
}

struct PeerListener {
    socket: ProofSocket,
    uid: u32,
}
impl axum::serve::Listener for PeerListener {
    type Io = tokio::net::UnixStream;
    type Addr = tokio::net::unix::SocketAddr;
    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            match self.socket.listener.accept().await {
                Ok((stream, addr)) if stream.peer_cred().is_ok_and(|cred| cred.uid() == self.uid) => {
                    return (stream, addr)
                }
                Ok(_) => tokio::task::yield_now().await,
                Err(_) => tokio::time::sleep(std::time::Duration::from_millis(100)).await,
            }
        }
    }
    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.socket.listener.local_addr()
    }
}
impl Controller {
    // Per configured peer and operation. The durable budget survives listener
    // and process restarts. Deny on storage errors, contention or clock rollback.
    async fn charge(&self, app: &App, uid: u32, prove: bool) -> XResult<bool> {
        let name = format!("agent-access/v1/ingress/{uid}/{}", if prove { "prove" } else { "start" });
        let agent = &self.pilot.agent;
        for _ in 0..4 {
            let prior = app.get_private(agent, &name).await?;
            let now = server::now_secs();
            let mut attempts: Vec<u64> =
                prior.as_deref().map(serde_json::from_slice).transpose().map_err(|_| deny())?.unwrap_or_default();
            if attempts.iter().any(|at| *at > now) {
                return Err(deny());
            }
            attempts.retain(|at| now - *at < 60);
            if attempts.len() >= 12 {
                return Ok(false);
            }
            attempts.push(now);
            if app
                .private_cas(agent, vec![Cond::eq(&name, prior)], vec![Op::put(&name, Some(encode(&attempts)?))])
                .await?
                .applied
            {
                return Ok(true);
            }
        }
        Err(deny())
    }

    /// The operator supplies a dedicated peer UID and a protected, already
    /// bound Unix socket. Never expose this socket through a shared proxy.
    async fn serve_authenticated_proof(
        self: Arc<Self>,
        app: Arc<App>,
        socket: ProofSocket,
        uid: u32,
    ) -> std::io::Result<()> {
        if app.config.legacy_pilot.as_ref() != Some(&self.pilot)
            || app.config.public_url.trim_end_matches('/') != self.issuer
        {
            return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "private listener required"));
        }
        axum::serve(PeerListener { socket, uid }, self.peer_routes(app.clone(), uid).with_state(app)).await
    }
    fn peer_routes(self: Arc<Self>, app: Arc<App>, uid: u32) -> Router<Arc<App>> {
        let limiter = self.clone();
        let private =
            axum::middleware::from_fn(move |request: axum::extract::Request, next: axum::middleware::Next| {
                let limiter = limiter.clone();
                let app = app.clone();
                async move {
                    use axum::response::IntoResponse;
                    let prove = match (request.method(), request.uri().path()) {
                        (&axum::http::Method::POST, "/private/chat/prove") => true,
                        (&axum::http::Method::POST, "/private/chat/start") => false,
                        _ => return next.run(request).await,
                    };
                    if ["forwarded", "x-forwarded-host", "x-forwarded-proto"]
                        .iter()
                        .any(|h| request.headers().contains_key(*h))
                    {
                        return StatusCode::BAD_REQUEST.into_response();
                    }
                    match limiter.charge(&app, uid, prove).await {
                        Ok(true) => {}
                        Ok(false) => return StatusCode::TOO_MANY_REQUESTS.into_response(),
                        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
                    }
                    next.run(request).await
                }
            });
        Router::new()
            .route("/private/chat/start", post(start))
            .route("/private/chat/prove", post(prove))
            .layer(DefaultBodyLimit::max(1024))
            .layer(Extension(self))
            .layer(private)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_mounted_fixture::common::TestServer;

    #[tokio::test]
    async fn peer_precedes_http_and_budgets_survive_reconstruction() {
        let key = [8u8; 32];
        let pin = Sha256::digest(
            [&[0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00][..], &key].concat(),
        )
        .into();
        let pilot = Pilot {
            owner: "did:web:owner.example".into(),
            agent: "did:web:agent.example".into(),
            host_spki_sha256: pin,
        };
        let server = TestServer::spawn_lone(|cfg| {
            cfg.legacy_pilot = Some(pilot.clone());
            cfg.rate_limits_enabled = true;
            cfg.public_url = "https://pds.example".into();
        })
        .await;
        let app = &server.app;
        let uid = tokio::net::UnixStream::pair().unwrap().0.peer_cred().unwrap().uid();
        let dir = super::socket::test_dir();
        use std::os::unix::fs::MetadataExt;
        let group = std::fs::metadata(&dir).unwrap().gid();
        let path = dir.join("proof.sock");
        let config = || PrivateProof {
            host_key: key,
            receipt_pin_hex: hex::encode([9; 32]),
            client: "https://chat.example/client".into(),
            resource: "https://chat.example".into(),
            redirect: "https://chat.example/callback".into(),
        };
        assert!(config().mount(app.clone(), &path, uid, group).await.is_err());
        assert!(!path.exists());
        if group != 0 {
            use tower::ServiceExt;
            let peer = uid.wrapping_add(1);
            let (account, listener) = config().mount(app.clone(), &path, peer, group).await.unwrap();
            let get = |path: &str| axum::http::Request::get(path).body(axum::body::Body::empty()).unwrap();
            for path in ["/private/chat/start", "/private/chat/prove"] {
                assert_eq!(account.clone().oneshot(get(path)).await.unwrap().status(), StatusCode::NOT_FOUND);
            }
            let public = crate::server::public_router(app).merge(account);
            let spoofed = axum::http::Request::post("/private/chat/prove").body(axum::body::Body::empty()).unwrap();
            assert_eq!(public.clone().oneshot(spoofed).await.unwrap().status(), StatusCode::NOT_FOUND);
            let status = public.oneshot(get("/account/chat/review")).await.unwrap().status();
            assert!(status.is_client_error() && status != StatusCode::NOT_FOUND);
            let task = tokio::spawn(listener);
            assert!(ProofSocket::submit_proof(&path, uid, group, [0; 32], [0; 64]).await.is_err());
            task.abort();
            let _ = task.await;
        }
        let root = "http://localhost/private/chat";
        let make = || {
            Arc::new(
                Controller::new(
                    app,
                    key,
                    [9; 32],
                    "https://chat.example/client".into(),
                    "https://chat.example".into(),
                    "https://chat.example/callback".into(),
                )
                .map_err(|e| e.message)
                .unwrap(),
            )
        };
        let spawn = |peer, socket| tokio::spawn(make().serve_authenticated_proof(app.clone(), socket, peer));
        let http = reqwest::Client::builder()
            .unix_socket(path.clone())
            .no_proxy()
            .pool_max_idle_per_host(0)
            .timeout(std::time::Duration::from_secs(3))
            .build()
            .unwrap();
        let post = |op: &str| http.post(format!("{root}/{op}")).json(&serde_json::json!({}));
        let denied = spawn(uid.wrapping_add(1), ProofSocket::bind(&path, group).await.unwrap());
        assert!(post("prove").send().await.is_err());
        denied.abort();
        let _ = denied.await;
        let task = spawn(uid, ProofSocket::bind(&path, group).await.unwrap());
        assert_eq!(http.get(format!("{root}/prove")).send().await.unwrap().status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(post("unknown").send().await.unwrap().status(), StatusCode::NOT_FOUND);
        for op in ["start", "prove"] {
            for h in ["forwarded", "x-forwarded-host", "x-forwarded-proto"] {
                assert_eq!(post(op).header(h, "spoof").send().await.unwrap().status(), StatusCode::BAD_REQUEST);
            }
            for _ in 0..12 {
                let status = post(op).send().await.unwrap().status();
                assert!(status.is_client_error() && status != StatusCode::TOO_MANY_REQUESTS);
            }
            assert_eq!(post(op).send().await.unwrap().status(), StatusCode::TOO_MANY_REQUESTS);
        }
        task.abort();
        let _ = task.await;
        let restarted = spawn(uid, ProofSocket::bind(&path, group).await.unwrap());
        for op in ["start", "prove"] {
            assert_eq!(post(op).send().await.unwrap().status(), StatusCode::TOO_MANY_REQUESTS);
        }
        assert!(make().charge(app, uid.wrapping_add(1), true).await.unwrap_or(false));
        assert!(ProofSocket::submit_proof(&path, uid.wrapping_add(1), group, [0; 32], [0; 64]).await.is_err());
        assert_eq!(
            ProofSocket::submit_proof(&path, uid, group, [0; 32], [0; 64]).await.unwrap(),
            StatusCode::TOO_MANY_REQUESTS
        );
        restarted.abort();
        let _ = restarted.await;
        std::fs::remove_dir_all(dir).unwrap();
        crate::server::shutdown(app).await;
    }
}

//! Explicit embedding only. No default startup listener or proxy.
use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Peer {
    Host,
    Bridge,
}

#[derive(Clone, Copy)]
pub struct IngressPeer<'a> {
    pub path: &'a std::path::Path,
    pub uid: u32,
    pub gid: u32,
}

impl PrivateProof {
    /// Return only the owner routes for the account service. The caller must
    /// supervise the separate local listener and stop serving on its failure.
    pub async fn mount(
        self,
        app: Arc<App>,
        host: IngressPeer<'_>,
        bridge: IngressPeer<'_>,
    ) -> std::io::Result<(Router, impl std::future::Future<Output = std::io::Result<()>> + Send + 'static)> {
        let refused = || std::io::Error::new(std::io::ErrorKind::PermissionDenied, "invalid proof mount");
        let service = tokio::net::UnixStream::pair()?.0.peer_cred()?.uid();
        if !app.config.rate_limits_enabled
            || host.uid == bridge.uid
            || host.gid == bridge.gid
            || host.path.parent() == bridge.path.parent()
            || [host, bridge].iter().any(|p| p.uid == service || p.uid == 0 || p.gid == 0)
        {
            return Err(refused());
        }
        let c = Arc::new(self.controller(&app).map_err(|_| refused())?);
        let proof = ProofSocket::bind(host.path, host.gid).await?;
        let reservation = ProofSocket::bind(bridge.path, bridge.gid).await?;
        let account = crate::server::public_boundary(c.clone().account_routes(&app));
        let host_uid = host.uid;
        let bridge_uid = bridge.uid;
        Ok((account, async move {
            tokio::select! {
                result = c.clone().serve_authenticated_proof(app.clone(), proof, host_uid, Peer::Host) => result,
                result = c.clone().serve_authenticated_proof(app.clone(), reservation, bridge_uid, Peer::Bridge) => result,
            }
        }))
    }
}

struct PeerListener {
    socket: ProofSocket,
    uid: u32,
    failure: tokio::sync::mpsc::Sender<std::io::Error>,
}
// Axum's Listener cannot return an error. Hand a terminal failure to the
// supervisor and stop accepting until it drops this listener.
async fn accept_error(failure: &tokio::sync::mpsc::Sender<std::io::Error>, error: std::io::Error) {
    use std::io::ErrorKind::*;
    // ENFILE and EMFILE can clear as existing connections close. Avoid
    // restarting the entire service or spinning while descriptors are scarce.
    if matches!(error.raw_os_error(), Some(23 | 24)) {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        return;
    }
    if matches!(error.kind(), Interrupted | ConnectionAborted | ConnectionReset | WouldBlock) {
        tokio::task::yield_now().await;
        return;
    }
    let _ = failure.try_send(error);
    std::future::pending::<()>().await;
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
                Err(error) => accept_error(&self.failure, error).await,
            }
        }
    }
    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.socket.listener.local_addr()
    }
}
impl Controller {
    fn account_routes(self: Arc<Self>, app: &Arc<App>) -> Router {
        self.clone()
            .review_routes()
            .merge(self.enrollment.clone().account(self.clone()))
            .with_state(app.clone())
            .layer(axum::middleware::from_fn_with_state(app.ratelimit.clone(), crate::ratelimit::layer))
    }

    // Per configured peer and operation. The durable budget survives listener
    // and process restarts. Deny on storage errors, contention or clock rollback.
    async fn charge(&self, app: &App, uid: u32, operation: &str) -> XResult<bool> {
        let name = format!("agent-access/v1/ingress/{uid}/{operation}");
        ticket::charge_budget(app, &self.pilot.agent, &name).await
    }

    /// The operator supplies a dedicated peer UID and a protected, already
    /// bound Unix socket. Never expose this socket through a shared proxy.
    async fn serve_authenticated_proof(
        self: Arc<Self>,
        app: Arc<App>,
        socket: ProofSocket,
        uid: u32,
        peer: Peer,
    ) -> std::io::Result<()> {
        if app.config.legacy_pilot.as_ref() != Some(&self.pilot)
            || app.config.public_url.trim_end_matches('/') != self.issuer
        {
            return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "private listener required"));
        }
        let (failure, mut failed) = tokio::sync::mpsc::channel(1);
        let listener = PeerListener { socket, uid, failure };
        let routes = self.peer_routes(app.clone(), uid, peer).with_state(app);
        tokio::select! {
            result = async move { axum::serve(listener, routes).await } => result,
            error = failed.recv() => Err(error.unwrap_or_else(|| std::io::Error::other("private listener exited"))),
        }
    }
    fn peer_routes(self: Arc<Self>, app: Arc<App>, uid: u32, peer: Peer) -> Router<Arc<App>> {
        let limiter = self.clone();
        let private =
            axum::middleware::from_fn(move |request: axum::extract::Request, next: axum::middleware::Next| {
                let limiter = limiter.clone();
                let app = app.clone();
                async move {
                    use axum::response::IntoResponse;
                    let (allowed, operation) = match (request.method(), request.uri().path()) {
                        (
                            &axum::http::Method::POST,
                            "/private/chat/prove"
                            | "/private/chat/enrollment/challenge"
                            | "/private/chat/enrollment/prove",
                        ) => (Peer::Host, "prove"),
                        (&axum::http::Method::POST, "/private/chat/start") => (Peer::Bridge, "start"),
                        (&axum::http::Method::POST, "/private/chat/authorize") => (Peer::Bridge, "authorize"),
                        _ => return next.run(request).await,
                    };
                    if peer != allowed {
                        return StatusCode::NOT_FOUND.into_response();
                    }
                    if ["forwarded", "x-forwarded-host", "x-forwarded-proto"]
                        .iter()
                        .any(|h| request.headers().contains_key(*h))
                    {
                        return StatusCode::BAD_REQUEST.into_response();
                    }
                    match limiter.charge(&app, uid, operation).await {
                        Ok(true) => {}
                        Ok(false) => return StatusCode::TOO_MANY_REQUESTS.into_response(),
                        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
                    }
                    next.run(request).await
                }
            });
        match peer {
            Peer::Host => self.enrollment.clone().private().route("/private/chat/prove", post(prove)),
            Peer::Bridge => Router::new()
                .route("/private/chat/start", post(start))
                .route("/private/chat/authorize", post(authorize)),
        }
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
    async fn descriptor_exhaustion_backs_off_without_stopping_the_service() {
        use tokio::time::{timeout, Duration, Instant};
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let retry = |code| {
            let tx = &tx;
            async move {
                let start = Instant::now();
                accept_error(tx, std::io::Error::from_raw_os_error(code)).await;
                assert!(start.elapsed() >= Duration::from_millis(950));
            }
        };
        timeout(Duration::from_secs(5), async { tokio::join!(retry(23), retry(24)) })
            .await
            .expect("descriptor exhaustion must retry");
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn fatal_accept_failure_reaches_supervisor() {
        use std::io::ErrorKind;
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        accept_error(&tx, ErrorKind::ConnectionAborted.into()).await;
        assert!(rx.try_recv().is_err());
        tokio::select! {
            _ = accept_error(&tx, ErrorKind::PermissionDenied.into()) => panic!("retried fatal error"),
            error = rx.recv() => assert_eq!(error.unwrap().kind(),ErrorKind::PermissionDenied),
            _ = tokio::time::sleep(std::time::Duration::from_secs(2)) => panic!("lost fatal error"),
        }
    }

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
        let second_dir = super::socket::test_dir();
        let second = second_dir.join("proof.sock");
        let host = IngressPeer { path: &path, uid: uid.wrapping_add(1), gid: group.max(1) };
        let bridge = IngressPeer { path: &second, uid: uid.wrapping_add(2), gid: group.max(1).wrapping_add(1) };
        for bad in [
            IngressPeer { uid, ..bridge },
            IngressPeer { uid: host.uid, ..bridge },
            IngressPeer { gid: host.gid, ..bridge },
            IngressPeer { path: &path, ..bridge },
            IngressPeer { uid: 0, ..bridge },
            IngressPeer { gid: 0, ..bridge },
        ] {
            assert!(config().mount(app.clone(), host, bad).await.is_err());
            assert!(!path.exists() && !second.exists());
        }
        std::fs::remove_dir_all(second_dir).unwrap();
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
        {
            use tower::ServiceExt;
            let account = make().account_routes(app);
            let get = |path: &str| axum::http::Request::get(path).body(axum::body::Body::empty()).unwrap();
            for path in [
                "/private/chat/start",
                "/private/chat/authorize",
                "/private/chat/redeem",
                "/private/chat/prove",
                "/private/chat/enrollment/challenge",
                "/private/chat/enrollment/prove",
            ] {
                assert_eq!(account.clone().oneshot(get(path)).await.unwrap().status(), StatusCode::NOT_FOUND);
            }
            let public = crate::server::public_router(app).merge(crate::server::public_boundary(account));
            let spoofed = axum::http::Request::post("/private/chat/prove").body(axum::body::Body::empty()).unwrap();
            assert_eq!(public.clone().oneshot(spoofed).await.unwrap().status(), StatusCode::NOT_FOUND);
            let status = public.oneshot(get("/account/chat/review")).await.unwrap().status();
            assert!(status.is_client_error() && status != StatusCode::NOT_FOUND);
        }
        let spawn =
            |peer, socket, role| tokio::spawn(make().serve_authenticated_proof(app.clone(), socket, peer, role));
        let http = reqwest::Client::builder()
            .unix_socket(path.clone())
            .no_proxy()
            .pool_max_idle_per_host(0)
            .timeout(std::time::Duration::from_secs(3))
            .build()
            .unwrap();
        let post = |op: &str| http.post(format!("{root}/{op}")).json(&serde_json::json!({}));
        let denied = spawn(uid.wrapping_add(1), ProofSocket::bind(&path, group).await.unwrap(), Peer::Host);
        assert!(post("prove").send().await.is_err());
        denied.abort();
        let _ = denied.await;
        for (role, op, forbidden) in [(Peer::Bridge, "start", "prove"), (Peer::Host, "prove", "start")] {
            let task = spawn(uid, ProofSocket::bind(&path, group).await.unwrap(), role);
            assert_eq!(http.get(format!("{root}/{op}")).send().await.unwrap().status(), StatusCode::METHOD_NOT_ALLOWED);
            assert_eq!(post("redeem").send().await.unwrap().status(), StatusCode::NOT_FOUND);
            if role == Peer::Host {
                assert_eq!(post("authorize").send().await.unwrap().status(), StatusCode::NOT_FOUND);
            } else {
                let response = http
                    .post(format!("{root}/authorize"))
                    .json(&serde_json::json!({
                        "session":B64.encode([7;32]),"action":"history","family":"forged"
                    }))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
                assert!(!response.text().await.unwrap().contains("forged"));
                for _ in 1..12 {
                    assert_eq!(post("authorize").send().await.unwrap().status(), StatusCode::UNAUTHORIZED);
                }
                assert_eq!(post("authorize").send().await.unwrap().status(), StatusCode::TOO_MANY_REQUESTS);
                assert_eq!(
                    post("authorize").header("forwarded", "spoof").send().await.unwrap().status(),
                    StatusCode::BAD_REQUEST
                );
            }
            assert_eq!(post("unknown").send().await.unwrap().status(), StatusCode::NOT_FOUND);
            if role == Peer::Bridge {
                for route in ["enrollment/challenge", "enrollment/prove"] {
                    assert_eq!(post(route).send().await.unwrap().status(), StatusCode::NOT_FOUND);
                }
            }
            for _ in 0..14 {
                assert_eq!(post(forbidden).send().await.unwrap().status(), StatusCode::NOT_FOUND);
            }
            for h in ["forwarded", "x-forwarded-host", "x-forwarded-proto"] {
                assert_eq!(post(op).header(h, "spoof").send().await.unwrap().status(), StatusCode::BAD_REQUEST);
            }
            for _ in 0..12 {
                let status = post(op).send().await.unwrap().status();
                assert!(status.is_client_error() && status != StatusCode::TOO_MANY_REQUESTS);
            }
            assert_eq!(post(op).send().await.unwrap().status(), StatusCode::TOO_MANY_REQUESTS);

            task.abort();
            let _ = task.await;
            let restarted = spawn(uid, ProofSocket::bind(&path, group).await.unwrap(), role);
            assert_eq!(post(op).send().await.unwrap().status(), StatusCode::TOO_MANY_REQUESTS);
            restarted.abort();
            let _ = restarted.await;
        }
        let restarted = spawn(uid, ProofSocket::bind(&path, group).await.unwrap(), Peer::Host);
        assert!(make().charge(app, uid.wrapping_add(1), "prove").await.unwrap_or(false));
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

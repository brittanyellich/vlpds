//! Dedicated adapter process only. No public PDS mount or general proxy.
use super::*;
use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
    response::IntoResponse,
};
use rustls::{server::WebPkiClientVerifier, RootCertStore, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use std::{io, path::PathBuf, time::Duration};
use tokio_rustls::TlsAcceptor;

#[derive(Clone)]
pub struct HostTranslator {
    accept: TlsAcceptor,
    client: [u8; 32],
    socket: PathBuf,
    uid: u32,
    gid: u32,
}
fn denied() -> io::Error {
    io::Error::other("host translation unavailable")
}
impl HostTranslator {
    /// Trust a dedicated client CA AND the independently reviewed SHA-256
    /// digest of the exact client certificate DER. No session resumption.
    pub fn new(
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
        ca: CertificateDer<'static>,
        client: [u8; 32],
        socket: PathBuf,
        uid: u32,
        gid: u32,
    ) -> io::Result<Self> {
        if client == [0; 32] || uid == 0 || gid == 0 {
            return Err(denied());
        }
        let mut roots = RootCertStore::empty();
        roots.add(ca).map_err(|_| denied())?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
            .build()
            .map_err(|_| denied())?;
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| denied())?
            .with_client_cert_verifier(verifier)
            .with_single_cert(chain, key)
            .map_err(|_| denied())?;
        config.send_tls13_tickets = 0;
        Ok(Self { accept: TlsAcceptor::from(Arc::new(config)), client, socket, uid, gid })
    }
    /// One authenticated HTTP/1 request per connection, including handshake.
    pub async fn serve_one(&self, stream: tokio::net::TcpStream) -> io::Result<()> {
        tokio::time::timeout(Duration::from_secs(5), async {
            let tls = self.accept.accept(stream).await.map_err(|_| denied())?;
            let leaf = tls.get_ref().1.peer_certificates().and_then(|chain| chain.first()).ok_or_else(denied)?;
            if Sha256::digest(leaf.as_ref())[..] != self.client {
                return Err(denied());
            }
            let svc = hyper::service::service_fn(|req: Request<hyper::body::Incoming>| async move {
                let mut response = match translate(&self.socket, self.uid, self.gid, req.map(Body::new)).await {
                    Ok(value) => Json(value).into_response(),
                    Err(_) => StatusCode::FORBIDDEN.into_response(),
                };
                response.headers_mut().insert(header::CACHE_CONTROL, axum::http::HeaderValue::from_static("no-store"));
                Ok::<_, std::convert::Infallible>(response)
            });
            hyper::server::conn::http1::Builder::new()
                .keep_alive(false)
                .serve_connection(hyper_util::rt::TokioIo::new(tls), svc)
                .await
                .map_err(|_| denied())
        })
        .await
        .map_err(|_| denied())?
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Signed {
    signature: String,
}

async fn translate(path: &std::path::Path, uid: u32, gid: u32, req: Request<Body>) -> io::Result<serde_json::Value> {
    use serde_json::json;
    let (parts, body) = req.into_parts();
    if parts.method != axum::http::Method::POST
        || parts.uri.authority().is_some()
        || parts.uri.query().is_some()
        || ["authorization", "cookie", "forwarded", "x-forwarded-host", "x-forwarded-proto"]
            .iter()
            .any(|k| parts.headers.contains_key(*k))
    {
        return Err(denied());
    }
    let raw = to_bytes(body, 1024).await.map_err(|_| denied())?;
    let (route, payload, ack) = match parts.uri.path() {
        "/v1/chat/enrollment/challenge" => {
            serde_json::from_slice::<Empty>(&raw).map_err(|_| denied())?;
            ("/private/chat/enrollment/challenge", json!({}), None)
        }
        "/v1/chat/enrollment/prove" => {
            let s: Signed = serde_json::from_slice(&raw).map_err(|_| denied())?;
            bytes::<64>(&s.signature).map_err(|_| denied())?;
            ("/private/chat/enrollment/prove", json!({"signature":s.signature}), Some(json!({"verified":true})))
        }
        "/v1/chat/prove" => {
            let p: Proof = serde_json::from_slice(&raw).map_err(|_| denied())?;
            bytes::<32>(&p.digest).map_err(|_| denied())?;
            bytes::<64>(&p.signature).map_err(|_| denied())?;
            (
                "/private/chat/prove",
                json!({"digest":p.digest,"signature":p.signature}),
                Some(json!({"verified":true,"digest":p.digest})),
            )
        }
        _ => return Err(denied()),
    };
    let stream = ProofSocket::connect(path, uid, gid).await?;
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream)).await.map_err(|_| denied())?;
    let request = Request::post(route)
        .header("host", "localhost")
        .header("content-type", "application/json")
        .body(Body::from(payload.to_string()))
        .map_err(|_| denied())?;
    let exchange = async move {
        let response = sender.send_request(request).await.map_err(|_| denied())?;
        match (ack, response.status()) {
            (Some(verified), StatusCode::NO_CONTENT) => Ok(verified),
            (None, StatusCode::OK) => {
                let raw = to_bytes(Body::new(response.into_body()), 8192).await.map_err(|_| denied())?;
                let challenge = std::str::from_utf8(&raw).map_err(|_| denied())?;
                Ok(json!({"challenge":challenge}))
            }
            _ => Err(denied()),
        }
    };
    tokio::pin!(exchange);
    tokio::select! {biased; result=&mut exchange=>result, _=conn=>exchange.await}
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    fn cert(name: &str) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut p = rcgen::CertificateParams::new(vec![name.into()]).unwrap();
        p.distinguished_name.push(rcgen::DnType::CommonName, name);
        (
            p.self_signed(&key).unwrap().der().clone(),
            rustls_pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
    }
    #[tokio::test]
    async fn pinned_client_and_only_a_private_204_can_verify() {
        let dir = super::super::socket::test_dir();
        let path = dir.join("proof.sock");
        let metadata = std::fs::metadata(&dir).unwrap();
        let (uid, gid) = (metadata.uid(), metadata.gid());
        let backend = ProofSocket::bind(&path, gid).await.unwrap();
        let (server, sk) = cert("localhost");
        let (client, ck) = cert("host.example");
        let mut roots = RootCertStore::empty();
        roots.add(server.clone()).unwrap();
        let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(vec![client.clone()], ck)
            .unwrap();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
        let listen = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listen.local_addr().unwrap();
        let adapter = HostTranslator::new(
            vec![server],
            sk,
            client.clone(),
            Sha256::digest(&client).into(),
            path.clone(),
            uid,
            gid,
        )
        .unwrap();
        let client_der = B64.encode(&client);
        let request = |adapter: HostTranslator, route: &'static str, body: String| {
            let connector = connector.clone();
            let leaf = client_der.clone();
            let listener = &listen;
            async move {
                let (stream, accepted) = tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
                let task = tokio::spawn(async move {
                    crate::agent_trace::checked(
                        &[&leaf, "host.example", &B64.encode([3; 64]), &B64.encode([2; 32]), "SYNTH-body"],
                        adapter.serve_one(accepted.unwrap().0),
                    )
                    .await
                });
                let mut tls = connector.connect("localhost".try_into().unwrap(), stream.unwrap()).await.unwrap();
                let wire=format!("POST /v1/chat/{route} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",body.len());
                let _ = tls.write_all(wire.as_bytes()).await;
                let mut reply = String::new();
                let _ = tls.read_to_string(&mut reply).await;
                (reply, task.await.unwrap())
            }
        };
        let body = serde_json::json!({"signature":B64.encode([3;64])}).to_string();
        assert!(request(adapter.clone(), "prove", "SYNTH-body".into()).await.0.starts_with("HTTP/1.1 403"));
        let mut bad = adapter.clone();
        bad.client = [1; 32];
        let (reply, result) = request(bad, "enrollment/prove", body.clone()).await;
        assert!(result.is_err() && reply.is_empty());
        for route in ["start", "enrollment/prove?query", "authorize"] {
            assert!(request(adapter.clone(), route, body.clone()).await.0.starts_with("HTTP/1.1 403"));
        }
        for (route, status) in [
            ("enrollment/prove", 200),
            ("enrollment/prove", 302),
            ("enrollment/prove", 403),
            ("enrollment/prove", 204),
            ("prove", 204),
            ("enrollment/challenge", 200),
        ] {
            let digest = B64.encode([2; 32]);
            let input = match route {
                "prove" => serde_json::json!({"signature":B64.encode([3;64]),"digest":digest}).to_string(),
                "enrollment/challenge" => "{}".into(),
                _ => body.clone(),
            };
            let payload = if route == "enrollment/challenge" {
                r#"{"raw": 1}"#
            } else if status == 204 {
                ""
            } else {
                r#"{"verified":true}"#
            };
            let respond = async {
                let (stream, _) = backend.listener.accept().await.unwrap();
                let service = hyper::service::service_fn(|req: Request<hyper::body::Incoming>| async move {
                    assert_eq!(req.uri().path(), format!("/private/chat/{route}"));
                    let _body = to_bytes(Body::new(req.into_body()), 1024).await.unwrap();
                    Ok::<_, std::convert::Infallible>(
                        axum::http::Response::builder().status(status).body(Body::from(payload)).unwrap(),
                    )
                });
                hyper::server::conn::http1::Builder::new()
                    .keep_alive(false)
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                    .await
                    .unwrap();
            };
            let ((reply, result), ()) = tokio::time::timeout(Duration::from_secs(8), async {
                tokio::join!(request(adapter.clone(), route, input), respond)
            })
            .await
            .unwrap();
            result.unwrap();
            assert_eq!(reply.contains("\"verified\":true"), status == 204, "{route} {status} {reply:?}");
            if route == "prove" {
                assert!(reply.contains(&digest))
            }
            if route == "enrollment/challenge" {
                assert!(reply.contains(r#"{\"raw\": 1}"#))
            }
        }
        drop(backend);
        std::fs::remove_dir_all(dir).unwrap();
    }
}

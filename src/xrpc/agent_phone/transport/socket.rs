//! One socket per dedicated service directory. The adapter and the PDS
//! independently pin each other's OS identity, never an HTTP header.
use std::{
    fs::{self, File},
    io::{self, ErrorKind, Write},
    os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Component, Path},
};
use tokio::net::{UnixListener, UnixStream};

pub struct ProofSocket {
    pub(super) listener: UnixListener,
    // Serializes bind and recovery through the entire listener lifetime.
    _lock: File,
}

fn refused() -> io::Error {
    io::Error::new(ErrorKind::PermissionDenied, "unsafe private socket")
}
fn directory(path: &Path, owner: u32) -> io::Result<&Path> {
    if !path.is_absolute()
        || path.file_name() != Some("proof.sock".as_ref())
        || path.components().any(|c| matches!(c, Component::ParentDir))
    {
        return Err(refused());
    }
    let dir = path.parent().ok_or_else(refused)?;
    if dir.canonicalize()?.as_os_str() != dir.as_os_str() || dir.join("proof.sock").as_os_str() != path.as_os_str() {
        return Err(refused());
    }
    for ancestor in dir.ancestors() {
        let m = fs::symlink_metadata(ancestor)?;
        // A root-owned sticky ancestor may contain our private directory.
        // The immediate directory itself must always be service-owned.
        let sticky = ancestor != dir && m.uid() == 0 && m.mode() & 0o1000 != 0;
        if !m.is_dir() || (m.uid() != owner && (ancestor == dir || m.uid() != 0)) || (m.mode() & 0o022 != 0 && !sticky)
        {
            return Err(refused());
        }
    }
    Ok(dir)
}

fn verify_dir(dir: &Path, group: u32) -> io::Result<()> {
    let m = fs::symlink_metadata(dir)?;
    if m.gid() != group || m.mode() & 0o777 != 0o710 {
        return Err(refused());
    }
    Ok(())
}
fn verify_socket(m: &fs::Metadata, owner: u32, group: u32) -> io::Result<()> {
    if !m.file_type().is_socket() || m.uid() != owner || m.gid() != group || m.mode() & 0o777 != 0o660 {
        return Err(refused());
    }
    Ok(())
}
impl ProofSocket {
    /// Bind only the reserved proof.sock in a service-owned directory.
    pub async fn bind(path: &Path, group: u32) -> io::Result<Self> {
        let owner = UnixStream::pair()?.0.peer_cred()?.uid();
        let dir = directory(path, owner)?;
        verify_dir(dir, group)?;
        let lock = File::open(dir)?;
        lock.try_lock().map_err(|_| refused())?;
        // A same-UID socket left by a different service is not ours.
        let marker = dir.join(".proof-socket");
        let previous = match fs::symlink_metadata(&marker) {
            Ok(m) if m.is_file() && m.uid() == owner && m.nlink() == 1 && m.mode() & 0o077 == 0 && m.len() <= 64 => {
                Some(fs::read_to_string(&marker)?)
            }
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            _ => return Err(refused()),
        };
        match fs::symlink_metadata(path) {
            Ok(m) => {
                if !m.file_type().is_socket()
                    || m.uid() != owner
                    || m.nlink() != 1
                    || previous != Some(format!("{}:{}", m.dev(), m.ino()))
                {
                    return Err(refused());
                }
                match tokio::time::timeout(std::time::Duration::from_secs(1), UnixStream::connect(path)).await {
                    Ok(Err(e)) if e.kind() == ErrorKind::ConnectionRefused => {}
                    _ => return Err(refused()),
                }
                let current = fs::symlink_metadata(path)?;
                if (m.dev(), m.ino()) != (current.dev(), current.ino()) {
                    return Err(refused());
                }
                fs::remove_file(path)?;
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let listener = UnixListener::bind(path)?;
        std::os::unix::fs::chown(path, None, Some(group))?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o660))?;
        let m = fs::symlink_metadata(path)?;
        verify_socket(&m, owner, group)?;
        let pending = dir.join(format!(".proof-{:016x}", rand::random::<u64>()));
        let mut file = File::options().write(true).create_new(true).mode(0o600).open(&pending)?;
        write!(file, "{}:{}", m.dev(), m.ino())?;
        fs::rename(pending, marker)?;
        Ok(Self { listener, _lock: lock })
    }

    /// Adapter side. Use this exact stream for HTTP, never reconnect by path.
    pub(super) async fn connect(path: &Path, server_uid: u32, group: u32) -> io::Result<UnixStream> {
        verify_dir(directory(path, server_uid)?, group)?;
        let m = fs::symlink_metadata(path)?;
        verify_socket(&m, server_uid, group)?;
        let stream = UnixStream::connect(path).await?;
        Self::authenticate(stream, server_uid)
    }
    /// Only the fixed proof operation. No pool, proxy, redirect or path retry.
    pub async fn submit_proof(
        path: &Path,
        server_uid: u32,
        group: u32,
        digest: [u8; 32],
        signature: [u8; 64],
    ) -> io::Result<axum::http::StatusCode> {
        use base64::Engine;
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            let stream = Self::connect(path, server_uid, group).await?;
            let (mut sender, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
                .await
                .map_err(|_| refused())?;
            let body = serde_json::json!({"digest":super::B64.encode(digest),"signature":super::B64.encode(signature)});
            let req = axum::http::Request::post("/private/chat/prove")
                .header("host", "localhost")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(body.to_string()))
                .map_err(|_| refused())?;
            tokio::select! {
                result=sender.send_request(req)=>result.map(|r|r.status()).map_err(|_|refused()),
                _=conn=>Err(refused())
            }
        })
        .await
        .map_err(|_| io::Error::from(ErrorKind::TimedOut))?
    }
    fn authenticate(stream: UnixStream, uid: u32) -> io::Result<UnixStream> {
        if stream.peer_cred()?.uid() != uid {
            return Err(refused());
        }
        Ok(stream)
    }
}

#[cfg(test)]
pub(super) fn test_dir() -> std::path::PathBuf {
    use std::os::unix::fs::DirBuilderExt;
    let dir = std::env::temp_dir().canonicalize().unwrap().join(format!("p{:012x}", rand::random::<u32>()));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o710)).unwrap();
    dir
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn protects_socket_and_authenticates_connected_peer() {
        let dir = test_dir();
        let path = dir.join("proof.sock");
        let group = fs::metadata(&dir).unwrap().gid();
        let uid = fs::metadata(&dir).unwrap().uid();
        assert!(directory(&path, uid.wrapping_add(1)).is_err());
        for mode in [0o770, 0o707] {
            fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).unwrap();
            assert!(ProofSocket::bind(&path, group).await.is_err());
        }
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o710)).unwrap();
        std::os::unix::fs::symlink(&dir, dir.join("alias")).unwrap();
        assert!(ProofSocket::bind(&dir.join("alias/proof.sock"), group).await.is_err());
        fs::write(&path, b"keep").unwrap();
        assert!(ProofSocket::bind(&path, group).await.is_err());
        assert_eq!(fs::read(&path).unwrap(), b"keep");
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink("missing", &path).unwrap();
        assert!(ProofSocket::bind(&path, group).await.is_err());
        fs::remove_file(&path).unwrap();
        drop(UnixListener::bind(&path).unwrap());
        assert!(ProofSocket::bind(&path, group).await.is_err());
        assert!(path.exists());
        fs::remove_file(&path).unwrap();
        assert!(ProofSocket::bind(&path, group.wrapping_add(1)).await.is_err());
        let live = ProofSocket::bind(&path, group).await.unwrap();
        assert!(ProofSocket::bind(&path, group).await.is_err());
        let m = fs::metadata(&path).unwrap();
        assert_eq!((m.gid(), m.mode() & 0o777), (group, 0o660));
        assert!(ProofSocket::connect(&path, uid, group.wrapping_add(1)).await.is_err());
        let client = ProofSocket::connect(&path, uid, group).await.unwrap();
        assert!(ProofSocket::authenticate(client, uid.wrapping_add(1)).is_err());
        drop(live);
        let recovered = ProofSocket::bind(&path, group).await.unwrap();
        assert!(ProofSocket::connect(&path, uid, group).await.is_ok());
        drop(recovered);
        fs::remove_dir_all(dir).unwrap();
    }
}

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

impl ProofSocket {
    /// Bind only the reserved proof.sock in a service-owned directory.
    pub async fn bind(path: &Path) -> io::Result<Self> {
        let owner = UnixStream::pair()?.0.peer_cred()?.uid();
        let dir = directory(path, owner)?;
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
        fs::set_permissions(path, fs::Permissions::from_mode(0o660))?;
        let m = fs::symlink_metadata(path)?;
        let pending = dir.join(format!(".proof-{:016x}", rand::random::<u64>()));
        let mut file = File::options().write(true).create_new(true).mode(0o600).open(&pending)?;
        write!(file, "{}:{}", m.dev(), m.ino())?;
        fs::rename(pending, marker)?;
        Ok(Self { listener, _lock: lock })
    }

    /// Adapter side. Use this exact stream for HTTP, never reconnect by path.
    pub async fn connect(path: &Path, server_uid: u32) -> io::Result<UnixStream> {
        directory(path, server_uid)?;
        let m = fs::symlink_metadata(path)?;
        if m.uid() != server_uid || !m.file_type().is_socket() || m.mode() & 0o007 != 0 {
            return Err(refused());
        }
        let stream = UnixStream::connect(path).await?;
        Self::authenticate(stream, server_uid)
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
    dir
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn protects_socket_and_authenticates_connected_peer() {
        let dir = test_dir();
        let path = dir.join("proof.sock");
        let uid = fs::metadata(&dir).unwrap().uid();
        assert!(directory(&path, uid.wrapping_add(1)).is_err());
        for mode in [0o770, 0o707] {
            fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).unwrap();
            assert!(ProofSocket::bind(&path).await.is_err());
        }
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(&dir, dir.join("alias")).unwrap();
        assert!(ProofSocket::bind(&dir.join("alias/proof.sock")).await.is_err());
        fs::write(&path, b"keep").unwrap();
        assert!(ProofSocket::bind(&path).await.is_err());
        assert_eq!(fs::read(&path).unwrap(), b"keep");
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink("missing", &path).unwrap();
        assert!(ProofSocket::bind(&path).await.is_err());
        fs::remove_file(&path).unwrap();
        drop(UnixListener::bind(&path).unwrap());
        assert!(ProofSocket::bind(&path).await.is_err());
        assert!(path.exists());
        fs::remove_file(&path).unwrap();
        let live = ProofSocket::bind(&path).await.unwrap();
        assert!(ProofSocket::bind(&path).await.is_err());
        let client = ProofSocket::connect(&path, uid).await.unwrap();
        assert!(ProofSocket::authenticate(client, uid.wrapping_add(1)).is_err());
        drop(live);
        let recovered = ProofSocket::bind(&path).await.unwrap();
        assert!(ProofSocket::connect(&path, uid).await.is_ok());
        drop(recovered);
        fs::remove_dir_all(dir).unwrap();
    }
}
